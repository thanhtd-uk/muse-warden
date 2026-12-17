"""SQLite (WAL mode) persistence layer for muse-warden."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from typing import Any

from .models import AccountStatus

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9-]+")
_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    cookies_enc TEXT NOT NULL,
    cookie_fingerprint TEXT NOT NULL,
    cookie_updated_at REAL NOT NULL,
    cookies_exp_json TEXT NOT NULL DEFAULT '{}',
    cookie_meta_json TEXT NOT NULL DEFAULT '{}',
    cookie_rotated_at REAL,
    last_onetap_at REAL,
    last_session_check_at REAL,
    vm_id TEXT,
    node_id TEXT NOT NULL,
    cached_tokens_enc TEXT,
    identity_json TEXT,
    status TEXT NOT NULL DEFAULT 'NEW',
    wake_interval_sec INTEGER,
    last_checked_at REAL,
    last_alive_at REAL,
    last_wake_at REAL,
    next_check_at REAL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    waking_attempts INTEGER NOT NULL DEFAULT 0,
    last_error_code TEXT,
    last_error_summary TEXT,
    alert_state_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS account_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT,
    error_code TEXT,
    detail TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_account_events_acc_time
    ON account_events(account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS channel_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    channel_type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    config_enc TEXT,
    config_public_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(account_id, channel_type)
);

CREATE TABLE IF NOT EXISTS test_chat_sessions (
    chat_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    vm_id TEXT NOT NULL,
    muse_session_id TEXT,
    state TEXT NOT NULL,
    last_activity_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    cleanup_attempts INTEGER NOT NULL DEFAULT 0,
    next_cleanup_at REAL,
    last_error_code TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_test_chat_sessions_state_due
    ON test_chat_sessions(state, expires_at, next_cleanup_at);

CREATE INDEX IF NOT EXISTS idx_test_chat_sessions_account
    ON test_chat_sessions(account_id);

CREATE TABLE IF NOT EXISTS test_voice_calls (
    call_id TEXT PRIMARY KEY,
    client_call_key TEXT NOT NULL UNIQUE,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    vm_id TEXT NOT NULL,
    isolated_session INTEGER NOT NULL DEFAULT 1,
    muse_session_id TEXT,
    remote_call_id TEXT NOT NULL,
    client_session_id TEXT NOT NULL,
    state TEXT NOT NULL,
    join_sent INTEGER NOT NULL DEFAULT 0,
    started_at REAL,
    ended_at REAL,
    last_heartbeat_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    max_ends_at REAL NOT NULL,
    cleanup_attempts INTEGER NOT NULL DEFAULT 0,
    next_cleanup_at REAL,
    last_error_code TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_test_voice_calls_state_due
    ON test_voice_calls(state, expires_at, max_ends_at, next_cleanup_at);

CREATE INDEX IF NOT EXISTS idx_test_voice_calls_account
    ON test_voice_calls(account_id);
"""


def normalize_slug(raw: str) -> str:
    slug = _SLUG_CLEAN_RE.sub("-", raw.strip().lower()).strip("-")
    if not slug:
        raise ValueError("Account ID must contain alphanumeric characters.")
    return slug[:64]


class Database:
    """Thread-safe SQLite WAL repository."""

    def __init__(
        self,
        db_path: str,
        retention_per_account: int = 200,
        retention_days: int = 14,
    ) -> None:
        self.db_path = db_path
        self.retention_per_account = retention_per_account
        self.retention_days = retention_days
        self._lock = threading.RLock()

        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(_SCHEMA_SQL)
            self._migrate_schema()
            self._conn.commit()

    def _migrate_schema(self) -> None:
        cols = {
            r["name"]
            for r in self._conn.execute("PRAGMA table_info(accounts)").fetchall()
        }
        migrations = (
            ("cookies_exp_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("cookie_meta_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("cookie_rotated_at", "REAL"),
            ("last_onetap_at", "REAL"),
            ("last_session_check_at", "REAL"),
        )
        for col, col_def in migrations:
            if col not in cols:
                self._conn.execute(f"ALTER TABLE accounts ADD COLUMN {col} {col_def}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        return d

    def list_accounts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM accounts ORDER BY created_at ASC, id ASC"
            ).fetchall()
        return [dict(r) | {"enabled": bool(r["enabled"])} for r in rows]

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM accounts WHERE id = ?", (account_id,)
            ).fetchone()
        return self._row_to_dict(row)

    def get_account_by_vm_id(self, vm_id: str) -> dict[str, Any] | None:
        cleaned = (vm_id or "").strip()
        if not cleaned:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM accounts WHERE vm_id = ? ORDER BY created_at ASC, id ASC LIMIT 1",
                (cleaned,),
            ).fetchone()
        return self._row_to_dict(row)

    def get_account_by_name_or_id(self, key: str) -> dict[str, Any] | None:
        cleaned = (key or "").strip()
        if not cleaned:
            return None
        try:
            slug = normalize_slug(cleaned)
        except ValueError:
            slug = None
        with self._lock:
            if slug:
                row = self._conn.execute(
                    "SELECT * FROM accounts WHERE id = ?", (slug,)
                ).fetchone()
                if row is not None:
                    return self._row_to_dict(row)
            row = self._conn.execute(
                "SELECT * FROM accounts WHERE LOWER(name) = LOWER(?) ORDER BY created_at ASC, id ASC LIMIT 1",
                (cleaned,),
            ).fetchone()
        return self._row_to_dict(row)

    def next_available_slug(self, prefix: str = "acc-") -> str:
        clean_prefix = _SLUG_CLEAN_RE.sub("-", prefix.strip().lower()).lstrip("-")
        if not clean_prefix:
            clean_prefix = "acc-"
        if not clean_prefix.endswith("-"):
            clean_prefix += "-"
        with self._lock:
            rows = self._conn.execute(
                "SELECT id FROM accounts WHERE id LIKE ?", (clean_prefix + "%",)
            ).fetchall()
        existing = {r["id"] for r in rows}
        idx = 1
        while True:
            candidate = f"{clean_prefix}{idx:02d}"
            if candidate not in existing:
                return candidate
            idx += 1

    def create_account(self, record: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO accounts (
                    id, name, notes, enabled, cookies_enc, cookie_fingerprint,
                    cookie_updated_at, cookies_exp_json, cookie_meta_json,
                    cookie_rotated_at, last_onetap_at, last_session_check_at,
                    vm_id, node_id, cached_tokens_enc,
                    identity_json, status, wake_interval_sec, last_checked_at,
                    last_alive_at, last_wake_at, next_check_at,
                    consecutive_failures, waking_attempts, last_error_code,
                    last_error_summary, alert_state_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["name"],
                    record.get("notes", ""),
                    1 if record.get("enabled", True) else 0,
                    record["cookies_enc"],
                    record["cookie_fingerprint"],
                    record.get("cookie_updated_at", now),
                    record.get("cookies_exp_json", "{}"),
                    record.get("cookie_meta_json", "{}"),
                    record.get("cookie_rotated_at"),
                    record.get("last_onetap_at"),
                    record.get("last_session_check_at"),
                    record.get("vm_id"),
                    record["node_id"],
                    record.get("cached_tokens_enc"),
                    record.get("identity_json"),
                    record.get("status", AccountStatus.NEW.value),
                    record.get("wake_interval_sec"),
                    record.get("last_checked_at"),
                    record.get("last_alive_at"),
                    record.get("last_wake_at"),
                    record.get("next_check_at"),
                    record.get("consecutive_failures", 0),
                    record.get("waking_attempts", 0),
                    record.get("last_error_code"),
                    record.get("last_error_summary"),
                    record.get("alert_state_json", "{}"),
                    record.get("created_at", now),
                    now,
                ),
            )
            self._conn.commit()
        created = self.get_account(record["id"])
        assert created is not None
        return created

    def update_account(self, account_id: str, fields: dict[str, Any]) -> dict[str, Any] | None:
        if not fields:
            return self.get_account(account_id)
        allowed = {
            "name",
            "notes",
            "enabled",
            "cookies_enc",
            "cookie_fingerprint",
            "cookie_updated_at",
            "cookies_exp_json",
            "cookie_meta_json",
            "cookie_rotated_at",
            "last_onetap_at",
            "last_session_check_at",
            "vm_id",
            "cached_tokens_enc",
            "identity_json",
            "status",
            "wake_interval_sec",
            "last_checked_at",
            "last_alive_at",
            "last_wake_at",
            "next_check_at",
            "consecutive_failures",
            "waking_attempts",
            "last_error_code",
            "last_error_summary",
            "alert_state_json",
        }
        payload: dict[str, Any] = {}
        for k, v in fields.items():
            if k not in allowed:
                raise ValueError(f"Unsupported column update: {k}")
            if k == "enabled":
                payload[k] = 1 if v else 0
            else:
                payload[k] = v
        payload["updated_at"] = time.time()

        cols = ", ".join(f"{k} = ?" for k in payload)
        vals = list(payload.values()) + [account_id]
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE accounts SET {cols} WHERE id = ?",
                vals,
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_account(account_id)

    def delete_account(self, account_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def list_due_accounts(self, now: float) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM accounts
                WHERE enabled = 1
                  AND status NOT IN (?, ?)
                  AND next_check_at IS NOT NULL
                  AND next_check_at <= ?
                ORDER BY next_check_at ASC
                """,
                (
                    AccountStatus.COOKIE_EXPIRED.value,
                    AccountStatus.DISABLED.value,
                    now,
                ),
            ).fetchall()
        return [dict(r) | {"enabled": bool(r["enabled"])} for r in rows]

    def list_wake_all_candidates(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM accounts
                WHERE enabled = 1
                  AND status NOT IN (?, ?)
                ORDER BY created_at ASC, id ASC
                """,
                (
                    AccountStatus.COOKIE_EXPIRED.value,
                    AccountStatus.DISABLED.value,
                ),
            ).fetchall()
        return [dict(r) | {"enabled": bool(r["enabled"])} for r in rows]

    def list_pending_alert_accounts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM accounts
                WHERE alert_state_json LIKE '%"pending_alert"%'
                ORDER BY updated_at ASC
                """
            ).fetchall()
        return [dict(r) | {"enabled": bool(r["enabled"])} for r in rows]

    def status_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in AccountStatus}
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM accounts GROUP BY status"
            ).fetchall()
        for row in rows:
            counts[row["status"]] = int(row["cnt"])
        return counts

    def append_event(
        self,
        account_id: str,
        event_type: str,
        old_status: str | None = None,
        new_status: str | None = None,
        error_code: str | None = None,
        detail: str = "",
        latency_ms: int | None = None,
    ) -> None:
        now = time.time()
        cutoff = now - self.retention_days * 86400
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO account_events (
                    account_id, event_type, old_status, new_status,
                    error_code, detail, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    account_id,
                    event_type,
                    old_status,
                    new_status,
                    error_code,
                    detail,
                    latency_ms,
                    now,
                ),
            )
            self._conn.execute(
                "DELETE FROM account_events WHERE account_id = ? AND created_at < ?",
                (account_id, cutoff),
            )
            self._conn.execute(
                """
                DELETE FROM account_events
                WHERE account_id = ?
                  AND id NOT IN (
                      SELECT id FROM account_events
                      WHERE account_id = ?
                      ORDER BY id DESC
                      LIMIT ?
                  )
                """,
                (account_id, account_id, self.retention_per_account),
            )
            self._conn.commit()

    def list_events(self, account_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM account_events
                WHERE account_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (account_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- Channel-agnostic binding repository (Phase 2 seam) -------------------

    def upsert_channel_binding(
        self,
        account_id: str,
        channel_type: str,
        enabled: bool,
        config_enc: str | None = None,
        config_public: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        pub_json = json.dumps(config_public or {}, separators=(",", ":"), ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO channel_bindings (
                    account_id, channel_type, enabled, config_enc,
                    config_public_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id, channel_type) DO UPDATE SET
                    enabled = excluded.enabled,
                    config_enc = COALESCE(excluded.config_enc, channel_bindings.config_enc),
                    config_public_json = excluded.config_public_json,
                    updated_at = excluded.updated_at
                """,
                (
                    account_id,
                    channel_type,
                    1 if enabled else 0,
                    config_enc,
                    pub_json,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM channel_bindings WHERE account_id = ? AND channel_type = ?",
                (account_id, channel_type),
            ).fetchone()
        assert row is not None
        return dict(row) | {"enabled": bool(row["enabled"])}

    def get_channel_binding(self, account_id: str, channel_type: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM channel_bindings WHERE account_id = ? AND channel_type = ?",
                (account_id, channel_type),
            ).fetchone()
        if row is None:
            return None
        return dict(row) | {"enabled": bool(row["enabled"])}

    def list_channel_bindings(self, channel_type: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if channel_type:
                rows = self._conn.execute(
                    "SELECT * FROM channel_bindings WHERE channel_type = ? ORDER BY account_id ASC",
                    (channel_type,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM channel_bindings ORDER BY account_id ASC, channel_type ASC"
                ).fetchall()
        return [dict(r) | {"enabled": bool(r["enabled"])} for r in rows]

    # -- Ephemeral Test Chat session metadata repository --------------------

    def create_test_chat_session(self, record: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        created_at = record.get("created_at", now)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO test_chat_sessions (
                    chat_id, account_id, vm_id, muse_session_id, state,
                    last_activity_at, expires_at, cleanup_attempts,
                    next_cleanup_at, last_error_code, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["chat_id"],
                    record["account_id"],
                    record["vm_id"],
                    record.get("muse_session_id"),
                    record["state"],
                    record.get("last_activity_at", created_at),
                    record["expires_at"],
                    record.get("cleanup_attempts", 0),
                    record.get("next_cleanup_at"),
                    record.get("last_error_code"),
                    created_at,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM test_chat_sessions WHERE chat_id = ?",
                (record["chat_id"],),
            ).fetchone()
        assert row is not None
        return dict(row)

    def get_test_chat_session(self, chat_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM test_chat_sessions WHERE chat_id = ?",
                (chat_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_test_chat_sessions_for_account(self, account_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM test_chat_sessions WHERE account_id = ? ORDER BY created_at ASC",
                (account_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_test_chat_session(
        self,
        chat_id: str,
        fields: dict[str, Any],
        *,
        expected_states: tuple[str, ...] | None = None,
    ) -> dict[str, Any] | None:
        if not fields:
            return self.get_test_chat_session(chat_id)
        allowed = {
            "muse_session_id",
            "state",
            "last_activity_at",
            "expires_at",
            "cleanup_attempts",
            "next_cleanup_at",
            "last_error_code",
        }
        payload: dict[str, Any] = {}
        for k, v in fields.items():
            if k not in allowed:
                raise ValueError(f"Unsupported test_chat_sessions column update: {k}")
            payload[k] = v
        payload["updated_at"] = time.time()

        cols = ", ".join(f"{k} = ?" for k in payload)
        vals: list[Any] = list(payload.values()) + [chat_id]
        sql = f"UPDATE test_chat_sessions SET {cols} WHERE chat_id = ?"
        if expected_states is not None:
            if not expected_states:
                return None
            placeholders = ", ".join("?" for _ in expected_states)
            sql += f" AND state IN ({placeholders})"
            vals.extend(expected_states)

        with self._lock:
            cur = self._conn.execute(sql, vals)
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT * FROM test_chat_sessions WHERE chat_id = ?",
                (chat_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def delete_test_chat_session(
        self,
        chat_id: str,
        *,
        expected_states: tuple[str, ...] | None = None,
    ) -> bool:
        sql = "DELETE FROM test_chat_sessions WHERE chat_id = ?"
        vals: list[Any] = [chat_id]
        if expected_states is not None:
            if not expected_states:
                return False
            placeholders = ", ".join("?" for _ in expected_states)
            sql += f" AND state IN ({placeholders})"
            vals.extend(expected_states)
        with self._lock:
            cur = self._conn.execute(sql, vals)
            self._conn.commit()
            return cur.rowcount > 0

    def recover_test_chat_sessions_on_startup(self, now: float | None = None) -> dict[str, int]:
        now = time.time() if now is None else now
        with self._lock:
            cur_new = self._conn.execute(
                "DELETE FROM test_chat_sessions WHERE state = 'new'"
            )
            cur_unknown = self._conn.execute(
                """
                UPDATE test_chat_sessions
                SET state = 'start_unknown',
                    last_error_code = 'START_UNKNOWN',
                    next_cleanup_at = NULL,
                    updated_at = ?
                WHERE state IN ('starting', 'closing_starting')
                  AND muse_session_id IS NULL
                """,
                (now,),
            )
            cur_closing = self._conn.execute(
                """
                UPDATE test_chat_sessions
                SET state = 'closing',
                    next_cleanup_at = ?,
                    updated_at = ?
                WHERE (state IN ('starting', 'closing_starting') AND muse_session_id IS NOT NULL)
                   OR state = 'active'
                """,
                (now, now),
            )
            self._conn.commit()
        return {
            "deleted_new": cur_new.rowcount,
            "marked_start_unknown": cur_unknown.rowcount,
            "recovered_closing": cur_closing.rowcount,
        }

    def delete_expired_new_test_chats(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        with self._lock:
            new_rows = self._conn.execute(
                "SELECT chat_id FROM test_chat_sessions WHERE state = 'new' AND expires_at <= ?",
                (now,),
            ).fetchall()
            deleted_ids = [r["chat_id"] for r in new_rows]
            if deleted_ids:
                self._conn.execute(
                    "DELETE FROM test_chat_sessions WHERE state = 'new' AND expires_at <= ?",
                    (now,),
                )
                self._conn.commit()
        return deleted_ids

    def list_expired_active_test_chats(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM test_chat_sessions
                WHERE state = 'active' AND expires_at <= ?
                ORDER BY expires_at ASC
                """,
                (now,),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_due_test_chat_cleanups(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM test_chat_sessions
                WHERE (state = 'closing'
                       AND (next_cleanup_at IS NULL OR next_cleanup_at <= ?))
                   OR (state = 'closing_starting' AND expires_at <= ?)
                ORDER BY COALESCE(next_cleanup_at, 0) ASC, created_at ASC
                """,
                (now, now),
            ).fetchall()
        return [dict(r) for r in rows]

    def reset_test_chat_cleanups_for_account(
        self, account_id: str, now: float | None = None
    ) -> int:
        now = time.time() if now is None else now
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE test_chat_sessions
                SET next_cleanup_at = ?,
                    last_error_code = NULL,
                    updated_at = ?
                WHERE account_id = ? AND state = 'closing'
                """,
                (now, now, account_id),
            )
            self._conn.commit()
            return cur.rowcount

    def count_pending_test_chat_cleanups(self) -> int:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM test_chat_sessions
                WHERE state IN ('closing', 'closing_starting', 'start_unknown')
                """
            ).fetchone()
        return int(row["cnt"]) if row else 0

    # -- Ephemeral Test Voice Call repository -------------------------------

    @staticmethod
    def _voice_row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["isolated_session"] = bool(d["isolated_session"])
        d["join_sent"] = bool(d["join_sent"])
        return d

    def reserve_test_voice_call(
        self, record: dict[str, Any], *, max_concurrent: int
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Atomically enforce idempotency, 1 call per account, and global max concurrency."""
        now = time.time()
        created_at = record.get("created_at", now)
        with self._lock:
            dup = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE client_call_key = ?",
                (record["client_call_key"],),
            ).fetchone()
            if dup is not None:
                return self._voice_row_to_dict(dup), "duplicate_key"

            acc_row = self._conn.execute(
                """
                SELECT * FROM test_voice_calls
                WHERE account_id = ? AND state IN ('starting', 'active', 'ending_call')
                ORDER BY created_at DESC LIMIT 1
                """,
                (record["account_id"],),
            ).fetchone()
            if acc_row is not None:
                return self._voice_row_to_dict(acc_row), "account_busy"

            glob_row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM test_voice_calls
                WHERE state IN ('starting', 'active')
                """
            ).fetchone()
            if glob_row and int(glob_row["cnt"]) >= max(1, int(max_concurrent)):
                return None, "capacity_full"

            self._conn.execute(
                """
                INSERT INTO test_voice_calls (
                    call_id, client_call_key, account_id, vm_id, isolated_session,
                    muse_session_id, remote_call_id, client_session_id, state,
                    join_sent, started_at, ended_at, last_heartbeat_at, expires_at,
                    max_ends_at, cleanup_attempts, next_cleanup_at, last_error_code,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["call_id"],
                    record["client_call_key"],
                    record["account_id"],
                    record["vm_id"],
                    1 if record.get("isolated_session", True) else 0,
                    record.get("muse_session_id"),
                    record["remote_call_id"],
                    record["client_session_id"],
                    record["state"],
                    1 if record.get("join_sent", False) else 0,
                    record.get("started_at"),
                    record.get("ended_at"),
                    record.get("last_heartbeat_at", created_at),
                    record["expires_at"],
                    record["max_ends_at"],
                    record.get("cleanup_attempts", 0),
                    record.get("next_cleanup_at"),
                    record.get("last_error_code"),
                    created_at,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE call_id = ?",
                (record["call_id"],),
            ).fetchone()
        return self._voice_row_to_dict(row), None

    def get_test_voice_call(self, call_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE call_id = ?",
                (call_id,),
            ).fetchone()
        return self._voice_row_to_dict(row)

    def get_test_voice_call_by_client_key(self, client_call_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE client_call_key = ?",
                (client_call_key,),
            ).fetchone()
        return self._voice_row_to_dict(row)

    def get_test_voice_call_by_account_and_key(
        self, account_id: str, client_call_key: str
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE account_id = ? AND client_call_key = ?",
                (account_id, client_call_key),
            ).fetchone()
        return self._voice_row_to_dict(row)

    def get_latest_test_voice_call_for_account(self, account_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE account_id = ? ORDER BY created_at DESC LIMIT 1",
                (account_id,),
            ).fetchone()
        return self._voice_row_to_dict(row)

    def list_test_voice_calls_for_account(self, account_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE account_id = ? ORDER BY created_at ASC",
                (account_id,),
            ).fetchall()
        out = [self._voice_row_to_dict(r) for r in rows]
        return [r for r in out if r is not None]

    def update_test_voice_call(
        self,
        call_id: str,
        fields: dict[str, Any],
        *,
        expected_states: tuple[str, ...] | None = None,
        require_unexpired_at: float | None = None,
    ) -> dict[str, Any] | None:
        if not fields:
            return self.get_test_voice_call(call_id)
        allowed = {
            "muse_session_id",
            "state",
            "join_sent",
            "started_at",
            "ended_at",
            "last_heartbeat_at",
            "expires_at",
            "max_ends_at",
            "cleanup_attempts",
            "next_cleanup_at",
            "last_error_code",
        }
        payload: dict[str, Any] = {}
        for k, v in fields.items():
            if k not in allowed:
                raise ValueError(f"Unsupported test_voice_calls column update: {k}")
            if k == "join_sent":
                payload[k] = 1 if v else 0
            else:
                payload[k] = v
        payload["updated_at"] = time.time()

        cols = ", ".join(f"{k} = ?" for k in payload)
        vals: list[Any] = list(payload.values()) + [call_id]
        sql = f"UPDATE test_voice_calls SET {cols} WHERE call_id = ?"
        if expected_states is not None:
            if not expected_states:
                return None
            placeholders = ", ".join("?" for _ in expected_states)
            sql += f" AND state IN ({placeholders})"
            vals.extend(expected_states)
        if require_unexpired_at is not None:
            sql += " AND expires_at > ? AND max_ends_at > ?"
            vals.extend((require_unexpired_at, require_unexpired_at))

        with self._lock:
            cur = self._conn.execute(sql, vals)
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT * FROM test_voice_calls WHERE call_id = ?",
                (call_id,),
            ).fetchone()
        return self._voice_row_to_dict(row)

    def delete_test_voice_call(
        self,
        call_id: str,
        *,
        expected_states: tuple[str, ...] | None = None,
    ) -> bool:
        sql = "DELETE FROM test_voice_calls WHERE call_id = ?"
        vals: list[Any] = [call_id]
        if expected_states is not None:
            if not expected_states:
                return False
            placeholders = ", ".join("?" for _ in expected_states)
            sql += f" AND state IN ({placeholders})"
            vals.extend(expected_states)
        with self._lock:
            cur = self._conn.execute(sql, vals)
            self._conn.commit()
            return cur.rowcount > 0

    def recover_test_voice_calls_on_startup(self, now: float | None = None) -> dict[str, int]:
        now = time.time() if now is None else now
        with self._lock:
            cur_ending = self._conn.execute(
                """
                UPDATE test_voice_calls
                SET state = 'ending_call',
                    ended_at = COALESCE(ended_at, ?),
                    next_cleanup_at = ?,
                    updated_at = ?
                WHERE state IN ('starting', 'active') AND join_sent = 1
                """,
                (now, now, now),
            )
            cur_deleting = self._conn.execute(
                """
                UPDATE test_voice_calls
                SET state = 'deleting_session',
                    ended_at = COALESCE(ended_at, ?),
                    next_cleanup_at = ?,
                    updated_at = ?
                WHERE state IN ('starting', 'active')
                  AND join_sent = 0
                  AND muse_session_id IS NOT NULL
                  AND TRIM(muse_session_id) != ''
                """,
                (now, now, now),
            )
            cur_unknown = self._conn.execute(
                """
                UPDATE test_voice_calls
                SET state = 'start_unknown',
                    last_error_code = 'START_UNKNOWN',
                    next_cleanup_at = NULL,
                    updated_at = ?
                WHERE state = 'starting'
                  AND join_sent = 0
                  AND (muse_session_id IS NULL OR TRIM(muse_session_id) = '')
                  AND isolated_session = 1
                """,
                (now,),
            )
            cur_deleted = self._conn.execute(
                """
                DELETE FROM test_voice_calls
                WHERE state IN ('starting', 'active')
                  AND join_sent = 0
                  AND (muse_session_id IS NULL OR TRIM(muse_session_id) = '')
                  AND isolated_session = 0
                """
            )
            self._conn.commit()
        return {
            "recovered_ending_call": cur_ending.rowcount,
            "recovered_deleting_session": cur_deleting.rowcount,
            "marked_start_unknown": cur_unknown.rowcount,
            "deleted_unjoined": cur_deleted.rowcount,
        }

    def list_expired_test_voice_calls(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM test_voice_calls
                WHERE state IN ('starting', 'active')
                  AND (expires_at <= ? OR max_ends_at <= ?)
                ORDER BY expires_at ASC
                """,
                (now, now),
            ).fetchall()
        out = [self._voice_row_to_dict(r) for r in rows]
        return [r for r in out if r is not None]

    def list_due_test_voice_call_cleanups(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM test_voice_calls
                WHERE state IN ('ending_call', 'deleting_session')
                  AND next_cleanup_at IS NOT NULL
                  AND next_cleanup_at <= ?
                ORDER BY next_cleanup_at ASC, created_at ASC
                """,
                (now,),
            ).fetchall()
        out = [self._voice_row_to_dict(r) for r in rows]
        return [r for r in out if r is not None]

    def reset_test_voice_call_cleanups_for_account(
        self, account_id: str, now: float | None = None
    ) -> int:
        now = time.time() if now is None else now
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE test_voice_calls
                SET cleanup_attempts = 0,
                    next_cleanup_at = ?,
                    last_error_code = NULL,
                    updated_at = ?
                WHERE account_id = ? AND state IN ('ending_call', 'deleting_session')
                """,
                (now, now, account_id),
            )
            self._conn.commit()
            return cur.rowcount

    def count_pending_test_voice_call_cleanups(self) -> int:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM test_voice_calls
                WHERE state IN ('ending_call', 'deleting_session', 'start_unknown')
                """
            ).fetchone()
        return int(row["cnt"]) if row else 0
