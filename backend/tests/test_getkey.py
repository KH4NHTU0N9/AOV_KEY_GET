import os
import sys
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

TEMP_DATA = Path(tempfile.mkdtemp(prefix="getkey_test_"))
os.environ["GATE_DATA_DIR"] = str(TEMP_DATA)
os.environ["AD_PROVIDER"] = "demo"
os.environ["AD_API_TOKEN"] = ""
os.environ["AD_PROVIDER_STEP2"] = ""
os.environ["AD_API_TOKEN_STEP2"] = ""
os.environ["DEMO_MIN_WAIT_SECONDS"] = "2"
os.environ["RATE_WINDOW_SECONDS"] = "3600"
os.environ["MAX_SESSIONS_PER_IP"] = "10"
os.environ["MAX_KEYS_PER_IP"] = "5"
os.environ["KEYAUTH_URL"] = ""
os.environ["KEYAUTH_ADMIN_TOKEN"] = ""

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app as gate_app  # noqa: E402

client = TestClient(gate_app.app)
HEADERS = {"User-Agent": "Mozilla/5.0 TestBrowser"}


def _solve_math(question: str) -> str:
    # Format: "a + b = ?"
    parts = question.replace("= ?", "").split("+")
    return str(int(parts[0].strip()) + int(parts[1].strip()))


def test_full_getkey_flow_and_antibot():
    # 1. Challenge endpoint
    ch = client.get("/api/v1/challenge", headers=HEADERS)
    assert ch.status_code == 200
    cdata = ch.json()
    ans = _solve_math(cdata["question"])

    # 2. Bad challenge answer blocked
    bad = client.post(
        "/api/v1/sessions",
        headers=HEADERS,
        json={
            "code": "device-test-1",
            "challenge_id": cdata["challenge_id"],
            "challenge_answer": "9999",
            "challenge_sig": cdata["challenge_sig"],
        },
    )
    assert bad.status_code == 403

    # 3. Valid challenge creates session
    ok = client.post(
        "/api/v1/sessions",
        headers=HEADERS,
        json={
            "code": "device-test-1",
            "challenge_id": cdata["challenge_id"],
            "challenge_answer": ans,
            "challenge_sig": cdata["challenge_sig"],
        },
    )
    assert ok.status_code == 200
    key_link = ok.json()["key_link"]
    token = key_link.split("token=")[1]

    # 4. Too fast claim blocked by anti-bot min wait
    fast = client.post(f"/api/v1/claim?token={token}", headers=HEADERS)
    assert fast.status_code == 429

    # 5. Tampered token rejected
    tampered = token[:-4] + "0000"
    bad_tok = client.post(f"/api/v1/claim?token={tampered}", headers=HEADERS)
    assert bad_tok.status_code == 403

    # 6. Wait past DEMO_MIN_WAIT_SECONDS -> key issued
    time.sleep(2.2)
    claimed = client.post(f"/api/v1/claim?token={token}", headers=HEADERS)
    assert claimed.status_code == 200
    j1 = claimed.json()
    assert j1["ok"] is True
    assert j1["already_claimed"] is False
    assert j1["license_key"].startswith("KTAOVFREE-")

    # 7. Replay claim returns same key safely (never mints a 2nd key)
    replay = client.post(f"/api/v1/claim?token={token}", headers=HEADERS)
    assert replay.status_code == 200
    assert replay.json()["already_claimed"] is True
    assert replay.json()["license_key"] == j1["license_key"]


def test_bot_user_agent_blocked():
    ch = client.get("/api/v1/challenge", headers=HEADERS).json()
    r = client.post(
        "/api/v1/sessions",
        headers={"User-Agent": "python-requests/2.31.0"},
        json={
            "code": "bot-test",
            "challenge_id": ch["challenge_id"],
            "challenge_answer": _solve_math(ch["question"]),
            "challenge_sig": ch["challenge_sig"],
        },
    )
    assert r.status_code == 403


def test_math_challenge_cannot_be_replayed_and_templates_escape():
    ch = client.get("/api/v1/challenge", headers=HEADERS).json()
    ans = _solve_math(ch["question"])
    payload = {
        "code": "replay-test-1",
        "challenge_id": ch["challenge_id"],
        "challenge_answer": ans,
        "challenge_sig": ch["challenge_sig"],
    }
    first = client.post("/api/v1/sessions", headers=HEADERS, json=payload)
    assert first.status_code == 200

    # Reusing the exact same solved math challenge must be blocked
    second = client.post("/api/v1/sessions", headers=HEADERS, json=payload)
    assert second.status_code == 403

    static_dir = Path(__file__).resolve().parents[1] / "static"
    for fname in ("admin.html", "unlock.html", "step2.html"):
        html = (static_dir / fname).read_text(encoding="utf-8")
        assert "escHtml(" in html


def test_dual_step_link4m_and_step2_flow():
    from urllib.parse import parse_qs, unquote, urlparse

    os.environ["AD_PROVIDER"] = "link4m"
    os.environ["AD_API_TOKEN"] = "testtoken4m"
    os.environ["AD_PROVIDER_STEP2"] = "demo"
    os.environ["MIN_STEP1_SECONDS"] = "2"
    os.environ["DEMO_MIN_WAIT_SECONDS"] = "2"
    try:
        ch = client.get("/api/v1/challenge", headers=HEADERS).json()
        res = client.post(
            "/api/v1/sessions",
            headers=HEADERS,
            json={
                "code": "dual-test-1",
                "challenge_id": ch["challenge_id"],
                "challenge_answer": _solve_math(ch["question"]),
                "challenge_sig": ch["challenge_sig"],
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["total_steps"] == 2
        assert body["provider"] == "link4m"
        assert body["key_link"].startswith("https://link4m.com/st?api=testtoken4m&url=")

        # Extract step2 token from Link4M target URL
        inner_url = unquote(parse_qs(urlparse(body["key_link"]).query)["url"][0])
        step2_tok = parse_qs(urlparse(inner_url).query)["token"][0]

        # Lookup claim token directly from session DB to test anti-skip protection
        sid = gate_app.db.verify_step2_token(step2_tok)
        assert sid is not None
        sess = gate_app.db.get_session_by_id(sid)
        claim_tok = sess["claim_token"]

        # Jumping directly to /api/v1/claim before Step 1 completes must fail with 403
        skip_r = client.post(f"/api/v1/claim?token={claim_tok}", headers=HEADERS)
        assert skip_r.status_code == 403

        # Step2 too fast must return 429
        fast_s2 = client.post(f"/api/v1/step2/init?token={step2_tok}", headers=HEADERS)
        assert fast_s2.status_code == 429

        # Wait Step 1 duration -> step2 init returns callback URL
        time.sleep(2.2)
        ok_s2 = client.post(f"/api/v1/step2/init?token={step2_tok}", headers=HEADERS)
        assert ok_s2.status_code == 200
        assert "step2_link" in ok_s2.json()

        # Claiming immediately after step2 init fails min wait (429)
        fast_claim = client.post(f"/api/v1/claim?token={claim_tok}", headers=HEADERS)
        assert fast_claim.status_code == 429

        # Wait Step 2 duration -> claim issues key
        time.sleep(2.2)
        done = client.post(f"/api/v1/claim?token={claim_tok}", headers=HEADERS)
        assert done.status_code == 200
        assert done.json()["license_key"].startswith("KTAOVFREE-")
    finally:
        os.environ["AD_PROVIDER"] = "demo"
        os.environ["AD_API_TOKEN"] = ""
        os.environ["AD_PROVIDER_STEP2"] = ""
        os.environ["AD_API_TOKEN_STEP2"] = ""
        os.environ.pop("MIN_STEP1_SECONDS", None)
