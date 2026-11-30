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
os.environ["AD_PROVIDER_STEP3"] = ""
os.environ["AD_API_TOKEN_STEP3"] = ""
os.environ["AD_PROVIDER_STEP4"] = ""
os.environ["AD_API_TOKEN_STEP4"] = ""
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


def _mock_link4m_client(monkeypatch):
    import shorteners
    captured_urls = []

    class _FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"status": "success", "shortenedUrl": f"https://link4m.net/mock{len(captured_urls)}"}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            captured_urls.append(url)
            return _FakeResp()

    monkeypatch.setattr(shorteners.httpx, "Client", _FakeClient)
    return captured_urls


def test_dual_step_link4m_and_step2_flow(monkeypatch):
    from urllib.parse import parse_qs, unquote, urlparse

    captured = _mock_link4m_client(monkeypatch)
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
        assert body["key_link"] == "https://link4m.net/mock1"
        assert captured[0].startswith("https://link4m.co/api-shorten/v2?api=testtoken4m&url=")

        # Extract step2 token from Link4M target URL and verify it targets /step on our server (never yeumoney)
        inner_url = unquote(parse_qs(urlparse(captured[0]).query)["url"][0])
        assert urlparse(inner_url).path == "/step"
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
        for k in (
            "AD_API_TOKEN",
            "AD_PROVIDER_STEP2", "AD_API_TOKEN_STEP2",
            "AD_PROVIDER_STEP3", "AD_API_TOKEN_STEP3",
            "AD_PROVIDER_STEP4", "AD_API_TOKEN_STEP4",
        ):
            os.environ[k] = ""
        os.environ["AD_PROVIDER"] = "demo"
        os.environ.pop("MIN_STEP1_SECONDS", None)


def test_four_step_flow_and_antiskip(monkeypatch):
    from urllib.parse import parse_qs, unquote, urlparse

    captured = _mock_link4m_client(monkeypatch)
    os.environ["AD_PROVIDER"] = "link4m"
    os.environ["AD_API_TOKEN"] = "tok1"
    os.environ["AD_PROVIDER_STEP2"] = "demo"
    os.environ["AD_PROVIDER_STEP3"] = "demo"
    os.environ["AD_PROVIDER_STEP4"] = "link4m"
    os.environ["AD_API_TOKEN_STEP4"] = "tok4"
    os.environ["MIN_STEP1_SECONDS"] = "1"
    os.environ["MIN_STEP4_SECONDS"] = "1"
    os.environ["DEMO_MIN_WAIT_SECONDS"] = "1"
    try:
        ch = client.get("/api/v1/challenge", headers=HEADERS).json()
        res = client.post(
            "/api/v1/sessions",
            headers=HEADERS,
            json={
                "code": "quad-test-1",
                "challenge_id": ch["challenge_id"],
                "challenge_answer": _solve_math(ch["question"]),
                "challenge_sig": ch["challenge_sig"],
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["total_steps"] == 4
        assert body["provider"] == "link4m"
        assert body["key_link"] == "https://link4m.net/mock1"
        assert captured[0].startswith("https://link4m.co/api-shorten/v2?api=tok1&url=")

        inner2 = unquote(parse_qs(urlparse(captured[0]).query)["url"][0])
        q2 = parse_qs(urlparse(inner2).query)
        assert q2["step"][0] == "2"
        tok2 = q2["token"][0]

        sid = gate_app.db.verify_step_token(tok2, 2)
        assert sid is not None
        sess = gate_app.db.get_session_by_id(sid)
        steps = gate_app.db.get_steps(sess)
        assert len(steps) == 4
        tok3 = steps[2]["token"]
        tok4 = steps[3]["token"]
        claim_tok = sess["claim_token"]

        # Jumping directly to Step 3 or Claim must fail 403
        assert client.post(f"/api/v1/step/init?step=3&token={tok3}", headers=HEADERS).status_code == 403
        assert client.post(f"/api/v1/claim?token={claim_tok}", headers=HEADERS).status_code == 403

        # Wait Step 1 -> Step 2 init
        time.sleep(1.2)
        s2 = client.post(f"/api/v1/step/init?step=2&token={tok2}", headers=HEADERS)
        assert s2.status_code == 200
        assert s2.json()["total_steps"] == 4
        assert "step=3" in s2.json()["next_link"]

        # Wait Step 2 -> Step 3 init
        time.sleep(1.2)
        s3 = client.post(f"/api/v1/step/init?step=3&token={tok3}", headers=HEADERS)
        assert s3.status_code == 200
        assert "step=4" in s3.json()["next_link"]

        # Wait Step 3 -> Step 4 init (Link4M API back to /unlock)
        time.sleep(1.2)
        s4 = client.post(f"/api/v1/step/init?step=4&token={tok4}", headers=HEADERS)
        assert s4.status_code == 200
        s4_link = s4.json()["next_link"]
        assert s4_link == "https://link4m.net/mock2"
        assert captured[1].startswith("https://link4m.co/api-shorten/v2?api=tok4&url=")
        inner4 = unquote(parse_qs(urlparse(captured[1]).query)["url"][0])
        assert urlparse(inner4).path == "/unlock"

        # Claiming immediately after Step 4 fails min wait 429
        assert client.post(f"/api/v1/claim?token={claim_tok}", headers=HEADERS).status_code == 429

        # Wait Step 4 -> Claim issues key
        time.sleep(1.2)
        done = client.post(f"/api/v1/claim?token={claim_tok}", headers=HEADERS)
        assert done.status_code == 200
        assert done.json()["license_key"].startswith("KTAOVFREE-")
    finally:
        for k in (
            "AD_API_TOKEN",
            "AD_PROVIDER_STEP2", "AD_API_TOKEN_STEP2",
            "AD_PROVIDER_STEP3", "AD_API_TOKEN_STEP3",
            "AD_PROVIDER_STEP4", "AD_API_TOKEN_STEP4",
            "MIN_STEP1_SECONDS", "MIN_STEP4_SECONDS",
        ):
            os.environ[k] = ""
        os.environ["AD_PROVIDER"] = "demo"
        os.environ["DEMO_MIN_WAIT_SECONDS"] = "2"


def test_shortener_rejects_chaining():
    import pytest
    import shorteners

    with pytest.raises(ValueError, match="Refusing to wrap shortener domain"):
        shorteners.shorten_ad_link("https://yeumoney.com/B6o4vwK", provider="link4m", api_token="tok")

    with pytest.raises(ValueError, match="Refusing to wrap shortener domain"):
        shorteners.shorten_ad_link("https://link4m.com/st?api=1&url=https://a.com", provider="yeumoney", api_token="tok")

    # Trailing DNS dot and IPv6/subdomain normalization
    with pytest.raises(ValueError, match="Refusing to wrap shortener domain"):
        shorteners.shorten_ad_link("https://yeumoney.com./B6o4vwK", provider="link4m", api_token="tok")
    assert shorteners._extract_host("https://[::1]:8010/unlock") == "::1"


def test_health_endpoint():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_db_concurrent_operations(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from db import GateDatabase

    conc_db = GateDatabase(tmp_path / "conc_db")
    now = int(time.time())

    with ThreadPoolExecutor(max_workers=12) as pool:
        # 20 concurrent consume_challenge_atomic on same cid -> exactly 1 succeeds
        challenge_results = list(
            pool.map(lambda _: conc_db.consume_challenge_atomic("shared-cid", now + 600), range(20))
        )
        assert sum(1 for ok in challenge_results if ok) == 1

        # 24 concurrent create_session + set_steps + get_session_by_id + log_event + stats
        def _run_session_ops(idx: int) -> str:
            sid = f"sess-{idx:02d}"
            tok = conc_db.sign_token(sid, f"nonce-{idx:02d}")
            conc_db.create_session(
                session_id=sid,
                claim_token=tok,
                client_code=f"code-{idx:02d}",
                ip_hash=f"ip-{idx % 4}",
                ua_hash="ua-hash",
                provider="demo",
                short_url=f"http://localhost/unlock?token={tok}",
                callback_url=f"http://localhost/unlock?token={tok}",
                min_wait_sec=1,
            )
            conc_db.set_steps(sid, [{"step": 1, "provider": "demo", "min_wait_sec": 1, "started_at": now}])
            loaded = conc_db.get_session_by_id(sid)
            assert loaded is not None and loaded["id"] == sid
            conc_db.log_event("conc_test", f"code-{idx:02d}", "ip-0", "ok", "concurrent")
            conc_db.stats()
            return sid

        sids = list(pool.map(_run_session_ops, range(24)))
        assert len(sids) == 24
        assert conc_db.stats()["sessions_total"] == 24

        # 16 concurrent reserve_claim_atomic on one session -> exactly 1 succeeds
        claim_results = list(
            pool.map(lambda _: conc_db.reserve_claim_atomic("sess-00", int(time.time())), range(16))
        )
        assert sum(1 for ok in claim_results if ok) == 1


def test_shortener_upstream_errors_return_502_json(monkeypatch):
    import json
    import httpx
    import pytest
    import shorteners

    secret_token = "secret-tok-123"

    def _make_client_cls(behavior):
        class _FailClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url):
                return behavior(url)

        return _FailClient

    # Mode 1: ReadTimeout
    def _timeout_behavior(url):
        raise httpx.ReadTimeout("timeout", request=httpx.Request("GET", url))

    # Mode 2: HTTP 503
    def _http_503_behavior(url):
        req = httpx.Request("GET", url)
        resp = httpx.Response(503, request=req, text="Service Unavailable")

        class _R:
            def raise_for_status(self):
                raise httpx.HTTPStatusError("503", request=req, response=resp)

            def json(self):
                return {}

        return _R()

    # Mode 3: Invalid non-JSON body
    def _bad_json_behavior(url):
        class _R:
            def raise_for_status(self):
                return None

            def json(self):
                raise json.JSONDecodeError("Expecting value", "<html>bad</html>", 0)

        return _R()

    # Mode 4: Non-dict JSON
    def _nondict_json_behavior(url):
        class _R:
            def raise_for_status(self):
                return None

            def json(self):
                return ["unexpected-list"]

        return _R()

    # Mode 5: Non-http short_url / javascript: URI
    def _bad_url_behavior(url):
        class _R:
            def raise_for_status(self):
                return None

            def json(self):
                return {"shortenedUrl": "javascript:alert(1)"}

        return _R()

    monkeypatch.setenv("AD_PROVIDER", "link4m")
    monkeypatch.setenv("AD_API_TOKEN", secret_token)
    monkeypatch.setenv("AD_PROVIDER_STEP2", "")

    for behavior in (
        _timeout_behavior,
        _http_503_behavior,
        _bad_json_behavior,
        _nondict_json_behavior,
        _bad_url_behavior,
    ):
        monkeypatch.setattr(shorteners.httpx, "Client", _make_client_cls(behavior))
        ch = client.get("/api/v1/challenge", headers=HEADERS).json()
        r = client.post(
            "/api/v1/sessions",
            headers=HEADERS,
            json={
                "code": "upstream-502-step1",
                "challenge_id": ch["challenge_id"],
                "challenge_answer": _solve_math(ch["question"]),
                "challenge_sig": ch["challenge_sig"],
            },
        )
        assert r.status_code == 502
        body = r.json()
        assert "detail" in body and body["detail"]
        assert secret_token not in r.text

    # Step 2 upstream failure + clean DB + retry recovery
    monkeypatch.setenv("AD_PROVIDER", "demo")
    monkeypatch.setenv("AD_API_TOKEN", "")
    monkeypatch.setenv("AD_PROVIDER_STEP2", "link4m")
    monkeypatch.setenv("AD_API_TOKEN_STEP2", secret_token)
    monkeypatch.setenv("DEMO_MIN_WAIT_SECONDS", "1")

    ch = client.get("/api/v1/challenge", headers=HEADERS).json()
    s1 = client.post(
        "/api/v1/sessions",
        headers=HEADERS,
        json={
            "code": "upstream-502-step2",
            "challenge_id": ch["challenge_id"],
            "challenge_answer": _solve_math(ch["question"]),
            "challenge_sig": ch["challenge_sig"],
        },
    )
    assert s1.status_code == 200
    step2_url = s1.json()["key_link"]
    step2_tok = step2_url.split("token=")[1]
    sid = gate_app.db.verify_step_token(step2_tok, 2)
    assert sid is not None

    time.sleep(1.2)
    monkeypatch.setattr(shorteners.httpx, "Client", _make_client_cls(_http_503_behavior))
    s2_fail = client.post(f"/api/v1/step/init?step=2&token={step2_tok}", headers=HEADERS)
    assert s2_fail.status_code == 502
    assert "detail" in s2_fail.json()
    assert secret_token not in s2_fail.text

    # DB step 2 must remain unstarted so user can retry cleanly
    sess_after_fail = gate_app.db.get_session_by_id(sid)
    steps_after_fail = gate_app.db.get_steps(sess_after_fail)
    assert steps_after_fail[1]["started_at"] is None
    assert steps_after_fail[1]["short_url"] is None

    # Retry succeeds once upstream recovers
    def _ok_behavior(url):
        class _R:
            def raise_for_status(self):
                return None

            def json(self):
                return {"shortenedUrl": "https://link4m.net/recovered-step2"}

        return _R()

    monkeypatch.setattr(shorteners.httpx, "Client", _make_client_cls(_ok_behavior))
    s2_ok = client.post(f"/api/v1/step/init?step=2&token={step2_tok}", headers=HEADERS)
    assert s2_ok.status_code == 200
    assert s2_ok.json()["next_link"] == "https://link4m.net/recovered-step2"
