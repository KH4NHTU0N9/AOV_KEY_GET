import hashlib
import hmac
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from db import GateDatabase
from shorteners import shorten_ad_link

BASE_DIR = Path(__file__).resolve().parent


def _load_env_file(env_path: Path) -> None:
    """Load key=value pairs from .env without overriding already-set environment variables."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env_file(BASE_DIR.parent / ".env")

DATA_DIR = Path(os.getenv("GATE_DATA_DIR", BASE_DIR / "data"))
STATIC_DIR = BASE_DIR / "static"

db = GateDatabase(DATA_DIR)
app = FastAPI(title="KT AOV Get-Key Portal", version="1.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

DEFAULT_MIN_WAIT_SEC = int(os.getenv("MIN_ELAPSED_SECONDS", "15"))
DEMO_MIN_WAIT_SEC = int(os.getenv("DEMO_MIN_WAIT_SECONDS", "3"))
RATE_WINDOW_SEC = int(os.getenv("RATE_WINDOW_SECONDS", "3600"))
MAX_SESSIONS_PER_IP = int(os.getenv("MAX_SESSIONS_PER_IP", "12"))
MAX_KEYS_PER_IP = int(os.getenv("MAX_KEYS_PER_IP", "4"))
DEFAULT_KEY_HOURS = int(os.getenv("FREE_KEY_DURATION_HOURS", "24"))
DEFAULT_KEY_PREFIX = os.getenv("FREE_KEY_PREFIX", "KTAOVFREE")
STRICT_IP_MATCH = os.getenv("STRICT_IP_MATCH", "false").lower() == "true"
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "false").lower() == "true"
BIND_CODE_ON_CREATE = os.getenv("BIND_CODE_ON_CREATE", "false").lower() == "true"

print(f"[KT AOV GetKey] Admin Token: {db.admin_token}")
print(f"[KT AOV GetKey] Ad Provider: {os.getenv('AD_PROVIDER', 'demo')}")


class CreateSessionRequest(BaseModel):
    code: str = Field(default="", max_length=128)
    turnstile_token: str = Field(default="")
    challenge_id: str = Field(default="")
    challenge_answer: str = Field(default="")
    challenge_sig: str = Field(default="")


def get_client_ip(request: Request) -> str:
    if TRUST_PROXY_HEADERS:
        fwd = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for") or ""
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def require_admin(x_admin_token: str = Header(default="")):
    if not x_admin_token or not hmac.compare_digest(x_admin_token, db.admin_token):
        raise HTTPException(status_code=401, detail="Invalid admin token")


def _sign_challenge(cid: str, expected_ans: str, ts: int) -> str:
    msg = f"{cid}:{expected_ans}:{ts}".encode("utf-8")
    return hmac.new(db.hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]


def _verify_builtin_challenge(cid: str, ans: str, sig: str) -> bool:
    parts = sig.split(":")
    if len(parts) != 2 or not cid:
        return False
    try:
        ts = int(parts[0])
    except ValueError:
        return False
    now = int(time.time())
    if abs(now - ts) > 600:
        return False
    expected_sig = _sign_challenge(cid, ans.strip(), ts)
    if not hmac.compare_digest(parts[1], expected_sig):
        return False
    return db.consume_challenge_atomic(cid, ts + 600)


def _verify_turnstile(token: str, ip: str) -> bool:
    secret = os.getenv("TURNSTILE_SECRET_KEY", "").strip()
    if not secret:
        return False
    if not token:
        return False
    try:
        with httpx.Client(timeout=8.0) as client:
            r = client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={"secret": secret, "response": token, "remoteip": ip},
            )
            return bool(r.json().get("success"))
    except Exception:
        return False


def _mint_license_key(client_code: str) -> tuple[str, bool]:
    keyauth_url = os.getenv("KEYAUTH_URL", "").strip().rstrip("/")
    keyauth_token = os.getenv("KEYAUTH_ADMIN_TOKEN", "").strip()
    if keyauth_url and keyauth_token:
        payload = {
            "count": 1,
            "prefix": DEFAULT_KEY_PREFIX,
            "duration_hours": DEFAULT_KEY_HOURS,
            "max_devices": 1,
            "note": f"Free GetKey code={client_code[:40]}",
            "activate_on_first_use": True,
        }
        if BIND_CODE_ON_CREATE and len(client_code.strip()) >= 8:
            payload["initial_device_id"] = client_code.strip()[:128]
        try:
            with httpx.Client(timeout=10.0) as client:
                r = client.post(
                    f"{keyauth_url}/api/admin/keys",
                    headers={"X-ADMIN-TOKEN": keyauth_token},
                    json=payload,
                )
                r.raise_for_status()
                created = r.json().get("created") or []
                if created:
                    return created[0]["license_key"], True
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"KeyAuth sync failed: {exc}")

    # Standalone fallback key format matching KeyAuth (unambiguous crockford-like alphabet)
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    segs = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return f"{DEFAULT_KEY_PREFIX}-{'-'.join(segs)}", False


@app.get("/", response_class=HTMLResponse)
@app.get("/get-key/", response_class=HTMLResponse)
def index_page():
    return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/unlock", response_class=HTMLResponse)
def unlock_page():
    return HTMLResponse((STATIC_DIR / "unlock.html").read_text(encoding="utf-8"))


@app.get("/step2", response_class=HTMLResponse)
def step2_page():
    return HTMLResponse((STATIC_DIR / "step2.html").read_text(encoding="utf-8"))


@app.get("/admin", response_class=HTMLResponse)
def admin_page():
    return HTMLResponse((STATIC_DIR / "admin.html").read_text(encoding="utf-8"))


@app.get("/api/v1/challenge")
def get_challenge():
    site_key = os.getenv("TURNSTILE_SITE_KEY", "").strip()
    a = secrets.randbelow(19) + 3
    b = secrets.randbelow(15) + 2
    cid = uuid.uuid4().hex[:12]
    ts = int(time.time())
    sig = f"{ts}:{_sign_challenge(cid, str(a + b), ts)}"
    return {
        "turnstile_enabled": bool(site_key and os.getenv("TURNSTILE_SECRET_KEY", "").strip()),
        "turnstile_site_key": site_key,
        "challenge_id": cid,
        "question": f"{a} + {b} = ?",
        "challenge_sig": sig,
        "ad_provider": os.getenv("AD_PROVIDER", "demo").strip().lower(),
        "duration_hours": DEFAULT_KEY_HOURS,
    }


@app.post("/api/v1/sessions")
def create_ad_session(body: CreateSessionRequest, request: Request):
    ip = get_client_ip(request)
    ip_hash = db.hash_value(ip)
    ua = request.headers.get("user-agent", "")
    if not ua or any(bot in ua.lower() for bot in ("python-requests", "scrapy", "headless", "phantomjs")):
        if os.getenv("ALLOW_BOT_UA", "false").lower() != "true":
            db.log_event("create_session", body.code, ip_hash, "blocked", "suspicious_ua")
            raise HTTPException(status_code=403, detail="Trình duyệt không hợp lệ (anti-bot)")

    code = (body.code or "").strip() or str(uuid.uuid4())
    if db.count_recent_ip_sessions(ip_hash, RATE_WINDOW_SEC) >= MAX_SESSIONS_PER_IP:
        db.log_event("create_session", code, ip_hash, "blocked", "ip_session_rate_limit")
        raise HTTPException(status_code=429, detail="Quá nhiều yêu cầu từ IP này, vui lòng thử lại sau.")

    if db.count_recent_ip_keys(ip_hash, RATE_WINDOW_SEC) >= MAX_KEYS_PER_IP:
        db.log_event("create_session", code, ip_hash, "blocked", "ip_key_quota_reached")
        raise HTTPException(status_code=429, detail="Bạn đã nhận đủ số key miễn phí trong giờ này.")

    # Verify anti-bot proof
    turnstile_secret = os.getenv("TURNSTILE_SECRET_KEY", "").strip()
    if turnstile_secret:
        if not _verify_turnstile(body.turnstile_token, ip):
            db.log_event("create_session", code, ip_hash, "blocked", "turnstile_failed")
            raise HTTPException(status_code=403, detail="Xác minh Cloudflare Turnstile thất bại.")
    else:
        if not _verify_builtin_challenge(body.challenge_id, body.challenge_answer, body.challenge_sig):
            db.log_event("create_session", code, ip_hash, "blocked", "challenge_failed")
            raise HTTPException(status_code=403, detail="Xác minh chống bot chưa đúng.")

    session_id = uuid.uuid4().hex
    nonce = secrets.token_hex(8)
    claim_token = db.sign_token(session_id, nonce)

    public_base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not public_base:
        public_base = str(request.base_url).rstrip("/")
    callback_url = f"{public_base}/unlock?token={claim_token}"

    step2_prov = os.getenv("AD_PROVIDER_STEP2", "").strip().lower()
    step2_api_tok = os.getenv("AD_API_TOKEN_STEP2", "").strip()
    dual_step = bool(step2_prov and (step2_prov == "demo" or step2_api_tok))

    step2_token = db.sign_step2_token(session_id, nonce) if dual_step else None
    step1_target = f"{public_base}/step2?token={step2_token}" if dual_step else callback_url

    prov, short_url = shorten_ad_link(step1_target)
    demo_wait = int(os.getenv("DEMO_MIN_WAIT_SECONDS", "3"))
    if dual_step:
        min_wait = demo_wait if prov == "demo" else int(os.getenv("MIN_STEP1_SECONDS", "8"))
    else:
        min_wait = demo_wait if prov == "demo" else int(os.getenv("MIN_ELAPSED_SECONDS", str(DEFAULT_MIN_WAIT_SEC)))

    sess = db.create_session(
        session_id=session_id,
        claim_token=claim_token,
        client_code=code,
        ip_hash=ip_hash,
        ua_hash=db.hash_value(ua),
        provider=f"{prov}+{step2_prov}" if dual_step else prov,
        short_url=short_url,
        callback_url=callback_url,
        min_wait_sec=min_wait,
    )
    if step2_token:
        db.set_step2_token(session_id, step2_token)
    db.log_event("create_session", code, ip_hash, "ok", f"provider={prov}" + (f"+{step2_prov}" if dual_step else ""))
    return {
        "ok": True,
        "code": code,
        "provider": prov,
        "total_steps": 2 if dual_step else 1,
        "key_link": sess["short_url"],
        "min_wait_sec": min_wait,
        "expires_at": sess["expires_at"],
    }


@app.post("/api/v1/step2/init")
def init_step2(token: str = Query(..., min_length=10), request: Request = None):
    ip = get_client_ip(request) if request else "127.0.0.1"
    ip_hash = db.hash_value(ip)
    session_id = db.verify_step2_token(token)
    if not session_id:
        db.log_event("step2_init", "", ip_hash, "blocked", "invalid_step2_token")
        raise HTTPException(status_code=403, detail="Token Bước 2 không hợp lệ hoặc đã bị sửa đổi.")

    sess = db.get_session_by_id(session_id)
    if not sess or not sess.get("step2_token") or not hmac.compare_digest(sess["step2_token"], token):
        db.log_event("step2_init", "", ip_hash, "blocked", "session_not_found")
        raise HTTPException(status_code=404, detail="Phiên Bước 2 không tồn tại.")

    now = int(time.time())
    if now > sess["expires_at"]:
        db.log_event("step2_init", sess["client_code"], ip_hash, "blocked", "session_expired")
        raise HTTPException(status_code=410, detail="Liên kết đã hết hạn, vui lòng tạo lại.")

    if sess.get("step2_verified_at") is None:
        elapsed = now - sess["created_at"]
        if elapsed < sess["min_wait_sec"]:
            remain = sess["min_wait_sec"] - elapsed
            db.log_event("step2_init", sess["client_code"], ip_hash, "blocked", f"step1_too_fast elapsed={elapsed}s")
            raise HTTPException(
                status_code=429,
                detail=f"Phát hiện vượt Bước 1 quá nhanh ({elapsed}s < {sess['min_wait_sec']}s). Vui lòng đợi thêm {remain}s rồi tải lại trang.",
            )

    step2_prov = os.getenv("AD_PROVIDER_STEP2", "demo").strip().lower()
    step2_api_tok = os.getenv("AD_API_TOKEN_STEP2", "").strip()
    step2_tpl = os.getenv("AD_CUSTOM_API_TEMPLATE_STEP2", "").strip()

    if sess.get("step2_short_url"):
        return {
            "ok": True,
            "provider": step2_prov,
            "step2_link": sess["step2_short_url"],
        }

    used_prov, step2_url = shorten_ad_link(
        sess["callback_url"],
        provider=step2_prov,
        api_token=step2_api_tok,
        custom_template=step2_tpl,
    )
    db.set_step2_ready(session_id, now, step2_url)
    db.log_event("step2_init", sess["client_code"], ip_hash, "ok", f"provider2={used_prov}")
    return {
        "ok": True,
        "provider": used_prov,
        "step2_link": step2_url,
    }


@app.post("/api/v1/claim")
def claim_key(token: str = Query(..., min_length=10), request: Request = None):
    ip = get_client_ip(request)
    ip_hash = db.hash_value(ip)
    session_id = db.verify_token_format(token)
    if not session_id:
        db.log_event("claim", "", ip_hash, "blocked", "invalid_hmac_token")
        raise HTTPException(status_code=403, detail="Token không hợp lệ hoặc đã bị sửa đổi.")

    sess = db.get_session_by_id(session_id)
    if not sess or not hmac.compare_digest(sess["claim_token"], token):
        db.log_event("claim", "", ip_hash, "blocked", "session_not_found")
        raise HTTPException(status_code=404, detail="Phiên vượt link không tồn tại.")

    now = int(time.time())
    if now > sess["expires_at"]:
        db.log_event("claim", sess["client_code"], ip_hash, "blocked", "session_expired")
        raise HTTPException(status_code=410, detail="Liên kết lấy key đã hết hạn, vui lòng tạo lại.")

    if sess["claimed_at"] is not None:
        if sess["issued_key"] == "__PENDING__":
            raise HTTPException(status_code=409, detail="Yêu cầu nhận key đang được xử lý, vui lòng thử lại sau vài giây.")
        return {
            "ok": True,
            "already_claimed": True,
            "license_key": sess["issued_key"],
            "code": sess["client_code"],
            "duration_hours": DEFAULT_KEY_HOURS,
        }

    if STRICT_IP_MATCH and not hmac.compare_digest(sess["ip_hash"], ip_hash):
        db.log_event("claim", sess["client_code"], ip_hash, "blocked", "ip_mismatch")
        raise HTTPException(status_code=403, detail="IP nhận key không khớp với IP tạo phiên.")

    if sess.get("step2_token"):
        verified_at = sess.get("step2_verified_at")
        if verified_at is None:
            db.log_event("claim", sess["client_code"], ip_hash, "blocked", "step1_not_completed")
            raise HTTPException(status_code=403, detail="Bạn chưa hoàn thành Bước 1/2.")
        step2_prov = os.getenv("AD_PROVIDER_STEP2", "demo").strip().lower()
        step2_min = int(os.getenv("DEMO_MIN_WAIT_SECONDS", "3")) if step2_prov == "demo" else int(os.getenv("MIN_STEP2_SECONDS", "15"))
        elapsed2 = now - verified_at
        if elapsed2 < step2_min:
            remain = step2_min - elapsed2
            db.log_event("claim", sess["client_code"], ip_hash, "blocked", f"step2_too_fast elapsed={elapsed2}s")
            raise HTTPException(
                status_code=429,
                detail=f"Phát hiện vượt Bước 2 quá nhanh ({elapsed2}s < {step2_min}s). Vui lòng đợi thêm {remain}s rồi tải lại trang.",
            )
    else:
        elapsed = now - sess["created_at"]
        if elapsed < sess["min_wait_sec"]:
            remain = sess["min_wait_sec"] - elapsed
            db.log_event("claim", sess["client_code"], ip_hash, "blocked", f"too_fast elapsed={elapsed}s")
            raise HTTPException(
                status_code=429,
                detail=f"Phát hiện vượt link quá nhanh ({elapsed}s < {sess['min_wait_sec']}s). Vui lòng đợi thêm {remain}s rồi tải lại trang.",
            )

    if not db.reserve_claim_atomic(session_id, now):
        latest = db.get_session_by_id(session_id)
        if latest and latest["issued_key"] and latest["issued_key"] != "__PENDING__":
            return {
                "ok": True,
                "already_claimed": True,
                "license_key": latest["issued_key"],
                "code": latest["client_code"],
                "duration_hours": DEFAULT_KEY_HOURS,
            }
        raise HTTPException(status_code=409, detail="Phiên vượt link đang được xử lý hoặc đã hết hạn.")

    try:
        license_key, synced = _mint_license_key(sess["client_code"])
    except Exception:
        db.release_claim(session_id)
        raise

    db.finalize_claim(session_id, license_key)

    issued = db.record_issued_key(
        license_key=license_key,
        client_code=sess["client_code"],
        ip_hash=ip_hash,
        provider=sess["provider"],
        duration_hours=DEFAULT_KEY_HOURS,
        synced_keyauth=synced,
    )
    db.log_event("claim", sess["client_code"], ip_hash, "ok", f"key={license_key} synced={synced}")
    return {
        "ok": True,
        "already_claimed": False,
        "license_key": license_key,
        "code": sess["client_code"],
        "duration_hours": DEFAULT_KEY_HOURS,
        "expires_at": issued["expires_at"],
        "synced_keyauth": synced,
    }


@app.get("/api/admin/overview", dependencies=[Depends(require_admin)])
def admin_overview():
    return {
        "ad_provider": os.getenv("AD_PROVIDER", "demo"),
        "min_wait_sec": DEFAULT_MIN_WAIT_SEC,
        "key_duration_hours": DEFAULT_KEY_HOURS,
        "keyauth_connected": bool(os.getenv("KEYAUTH_URL", "").strip() and os.getenv("KEYAUTH_ADMIN_TOKEN", "").strip()),
        "turnstile_enabled": bool(os.getenv("TURNSTILE_SITE_KEY", "").strip() and os.getenv("TURNSTILE_SECRET_KEY", "").strip()),
        **db.stats(),
    }
