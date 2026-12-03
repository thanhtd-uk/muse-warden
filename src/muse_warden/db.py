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
            self._conn.commit()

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
                    cookie_updated_at, vm_id, node_id, cached_tokens_enc,
                    identity_json, status, wake_interval_sec, last_checked_at,
                    last_alive_at, last_wake_at, next_check_at,
                    consecutive_failures, waking_attempts, last_error_code,
                    last_error_summary, alert_state_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["name"],
                    record.get("notes", ""),
                    1 if record.get("enabled", True) else 0,
                    record["cookies_enc"],
                    record["cookie_fingerprint"],
                    record.get("cookie_updated_at", now),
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
