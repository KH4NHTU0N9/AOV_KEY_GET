import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


class GateDatabase:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "getkey.db"
        self._lock = threading.RLock()
        self.conn = _connect(self.db_path)
        self.secret_file = self.data_dir / ".hmac_secret"
        self.admin_token_file = self.data_dir / ".admin_token"
        self._init_schema()
        self.hmac_secret = self._load_or_create_secret()
        self.admin_token = self._load_or_create_admin_token()

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def _load_or_create_secret(self) -> str:
        env = os.getenv("GATE_HMAC_SECRET", "").strip()
        if env:
            return env
        if self.secret_file.exists():
            return self.secret_file.read_text(encoding="utf-8").strip()
        val = secrets.token_hex(32)
        self.secret_file.write_text(val, encoding="utf-8")
        try:
            os.chmod(self.secret_file, 0o600)
        except OSError:
            pass
        return val

    def _load_or_create_admin_token(self) -> str:
        env = os.getenv("GATE_ADMIN_TOKEN", "").strip()
        if env:
            return env
        if self.admin_token_file.exists():
            return self.admin_token_file.read_text(encoding="utf-8").strip()
        val = secrets.token_urlsafe(24)
        self.admin_token_file.write_text(val, encoding="utf-8")
        try:
            os.chmod(self.admin_token_file, 0o600)
        except OSError:
            pass
        return val

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ad_sessions (
                    id TEXT PRIMARY KEY,
                    claim_token TEXT UNIQUE NOT NULL,
                    client_code TEXT NOT NULL,
                    ip_hash TEXT NOT NULL,
                    ua_hash TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    short_url TEXT NOT NULL,
                    callback_url TEXT NOT NULL,
                    min_wait_sec INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    claimed_at INTEGER,
                    issued_key TEXT,
                    step2_token TEXT,
                    step2_short_url TEXT,
                    step2_verified_at INTEGER,
                    steps_json TEXT
                );

                CREATE TABLE IF NOT EXISTS issued_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    license_key TEXT UNIQUE NOT NULL,
                    client_code TEXT NOT NULL,
                    ip_hash TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    duration_hours INTEGER NOT NULL,
                    synced_keyauth INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS gate_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event TEXT NOT NULL,
                    client_code TEXT,
                    ip_hash TEXT,
                    status TEXT NOT NULL,
                    detail TEXT,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS used_challenges (
                    cid TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                );
                """
            )
            # Migrate existing ad_sessions table if upgrading from single-step schema
            existing_cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(ad_sessions)").fetchall()
            }
            for col, col_type in (
                ("step2_token", "TEXT"),
                ("step2_short_url", "TEXT"),
                ("step2_verified_at", "INTEGER"),
                ("steps_json", "TEXT"),
            ):
                if col not in existing_cols:
                    self.conn.execute(f"ALTER TABLE ad_sessions ADD COLUMN {col} {col_type}")
            self.conn.commit()

    @staticmethod
    def hash_value(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def sign_token(self, session_id: str, nonce: str) -> str:
        msg = f"{session_id}.{nonce}".encode("utf-8")
        sig = hmac.new(self.hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]
        return f"{session_id}.{nonce}.{sig}"

    def verify_token_format(self, token: str) -> Optional[str]:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        session_id, nonce, sig = parts
        expected = hmac.new(
            self.hmac_secret.encode("utf-8"),
            f"{session_id}.{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        if not hmac.compare_digest(sig, expected):
            return None
        return session_id

    def sign_step_token(self, session_id: str, nonce: str, step: int) -> str:
        msg = f"step{step}:{session_id}.{nonce}".encode("utf-8")
        sig = hmac.new(self.hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]
        return f"{session_id}.{nonce}.{sig}"

    def verify_step_token(self, token: str, step: int) -> Optional[str]:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        session_id, nonce, sig = parts
        expected = hmac.new(
            self.hmac_secret.encode("utf-8"),
            f"step{step}:{session_id}.{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        if not hmac.compare_digest(sig, expected):
            return None
        return session_id

    def sign_step2_token(self, session_id: str, nonce: str) -> str:
        return self.sign_step_token(session_id, nonce, 2)

    def verify_step2_token(self, token: str) -> Optional[str]:
        return self.verify_step_token(token, 2)

    def set_step2_token(self, session_id: str, step2_token: str) -> None:
        with self._write_tx() as conn:
            conn.execute(
                "UPDATE ad_sessions SET step2_token = ? WHERE id = ?",
                (step2_token, session_id),
            )

    def set_step2_ready(self, session_id: str, verified_at: int, step2_short_url: str) -> None:
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE ad_sessions
                SET step2_verified_at = COALESCE(step2_verified_at, ?),
                    step2_short_url = ?
                WHERE id = ?
                """,
                (verified_at, step2_short_url, session_id),
            )

    def set_steps(self, session_id: str, steps: List[Dict[str, Any]]) -> None:
        step2 = steps[1] if len(steps) >= 2 else None
        with self._write_tx() as conn:
            conn.execute(
                """
                UPDATE ad_sessions
                SET steps_json = ?,
                    step2_token = COALESCE(?, step2_token),
                    step2_short_url = COALESCE(?, step2_short_url),
                    step2_verified_at = COALESCE(step2_verified_at, ?)
                WHERE id = ?
                """,
                (
                    json.dumps(steps),
                    step2.get("token") if step2 else None,
                    step2.get("short_url") if step2 else None,
                    step2.get("started_at") if step2 else None,
                    session_id,
                ),
            )

    @staticmethod
    def get_steps(sess: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = sess.get("steps_json")
        if not raw:
            return []
        try:
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def count_recent_ip_sessions(self, ip_hash: str, window_sec: int) -> int:
        cutoff = int(time.time()) - window_sec
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) AS c FROM ad_sessions WHERE ip_hash = ? AND created_at >= ?",
                (ip_hash, cutoff),
            ).fetchone()
            return int(row["c"]) if row else 0

    def count_recent_ip_keys(self, ip_hash: str, window_sec: int) -> int:
        cutoff = int(time.time()) - window_sec
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) AS c FROM issued_keys WHERE ip_hash = ? AND created_at >= ?",
                (ip_hash, cutoff),
            ).fetchone()
            return int(row["c"]) if row else 0

    def create_session(
        self,
        session_id: str,
        claim_token: str,
        client_code: str,
        ip_hash: str,
        ua_hash: str,
        provider: str,
        short_url: str,
        callback_url: str,
        min_wait_sec: int,
        ttl_sec: int = 900,
    ) -> Dict[str, Any]:
        now = int(time.time())
        expires_at = now + ttl_sec
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO ad_sessions (
                    id, claim_token, client_code, ip_hash, ua_hash,
                    provider, short_url, callback_url, min_wait_sec,
                    created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    claim_token,
                    client_code,
                    ip_hash,
                    ua_hash,
                    provider,
                    short_url,
                    callback_url,
                    min_wait_sec,
                    now,
                    expires_at,
                ),
            )
        return {
            "id": session_id,
            "claim_token": claim_token,
            "short_url": short_url,
            "created_at": now,
            "expires_at": expires_at,
            "min_wait_sec": min_wait_sec,
        }

    def get_session_by_id(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM ad_sessions WHERE id = ?", (session_id,)).fetchone()
            return dict(row) if row else None

    def consume_challenge_atomic(self, cid: str, expires_at: int) -> bool:
        now = int(time.time())
        with self._write_tx() as conn:
            conn.execute("DELETE FROM used_challenges WHERE expires_at < ?", (now,))
            cur = conn.execute(
                "INSERT OR IGNORE INTO used_challenges (cid, expires_at) VALUES (?, ?)",
                (cid, expires_at),
            )
            return cur.rowcount == 1

    def reserve_claim_atomic(self, session_id: str, now: int) -> bool:
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE ad_sessions
                SET claimed_at = ?, issued_key = '__PENDING__'
                WHERE id = ? AND claimed_at IS NULL AND expires_at >= ?
                """,
                (now, session_id, now),
            )
            return cur.rowcount == 1

    def finalize_claim(self, session_id: str, issued_key: str) -> None:
        with self._write_tx() as conn:
            conn.execute(
                "UPDATE ad_sessions SET issued_key = ? WHERE id = ? AND issued_key = '__PENDING__'",
                (issued_key, session_id),
            )

    def release_claim(self, session_id: str) -> None:
        with self._write_tx() as conn:
            conn.execute(
                "UPDATE ad_sessions SET claimed_at = NULL, issued_key = NULL WHERE id = ? AND issued_key = '__PENDING__'",
                (session_id,),
            )

    def mark_claimed_atomic(self, session_id: str, issued_key: str) -> bool:
        now = int(time.time())
        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE ad_sessions
                SET claimed_at = ?, issued_key = ?
                WHERE id = ? AND claimed_at IS NULL
                """,
                (now, issued_key, session_id),
            )
            return cur.rowcount == 1

    def record_issued_key(
        self,
        license_key: str,
        client_code: str,
        ip_hash: str,
        provider: str,
        duration_hours: int,
        synced_keyauth: bool,
    ) -> Dict[str, Any]:
        now = int(time.time())
        expires_at = now + duration_hours * 3600
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO issued_keys (
                    license_key, client_code, ip_hash, provider,
                    duration_hours, synced_keyauth, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    license_key,
                    client_code,
                    ip_hash,
                    provider,
                    duration_hours,
                    1 if synced_keyauth else 0,
                    now,
                    expires_at,
                ),
            )
        return {
            "license_key": license_key,
            "client_code": client_code,
            "provider": provider,
            "duration_hours": duration_hours,
            "synced_keyauth": synced_keyauth,
            "created_at": now,
            "expires_at": expires_at,
        }

    def log_event(self, event: str, client_code: str, ip_hash: str, status: str, detail: str = "") -> None:
        with self._write_tx() as conn:
            conn.execute(
                "INSERT INTO gate_logs (event, client_code, ip_hash, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (event, client_code, ip_hash, status, detail[:400], int(time.time())),
            )

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            sess_total = self.conn.execute("SELECT COUNT(*) AS c FROM ad_sessions").fetchone()["c"]
            claimed_total = self.conn.execute("SELECT COUNT(*) AS c FROM ad_sessions WHERE claimed_at IS NOT NULL").fetchone()["c"]
            blocked_total = self.conn.execute("SELECT COUNT(*) AS c FROM gate_logs WHERE status = 'blocked'").fetchone()["c"]
            keys = [dict(r) for r in self.conn.execute("SELECT * FROM issued_keys ORDER BY id DESC LIMIT 100").fetchall()]
            logs = [dict(r) for r in self.conn.execute("SELECT * FROM gate_logs ORDER BY id DESC LIMIT 60").fetchall()]
            return {
                "sessions_total": sess_total,
                "claimed_total": claimed_total,
                "blocked_total": blocked_total,
                "keys": keys,
                "logs": logs,
            }
