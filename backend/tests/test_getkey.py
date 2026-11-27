import os
import sys
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

TEMP_DATA = Path(tempfile.mkdtemp(prefix="getkey_test_"))
os.environ["GATE_DATA_DIR"] = str(TEMP_DATA)
os.environ["AD_PROVIDER"] = "demo"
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
    for fname in ("admin.html", "unlock.html"):
        html = (static_dir / fname).read_text(encoding="utf-8")
        assert "escHtml(" in html
