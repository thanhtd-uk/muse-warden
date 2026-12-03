"""Domain models, status enums, API DTOs, and channel-agnostic chat contracts."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AccountStatus(str, Enum):
    NEW = "NEW"
    ALIVE = "ALIVE"
    SLEEPING = "SLEEPING"
    WAKING = "WAKING"
    COOKIE_EXPIRED = "COOKIE_EXPIRED"
    ERROR = "ERROR"
    DISABLED = "DISABLED"


class CircuitState(str, Enum):
    NORMAL = "NORMAL"
    DEGRADED = "DEGRADED"
    HALF_OPEN = "HALF_OPEN"


class AccountCreate(BaseModel):
    id: str | None = Field(default=None, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    cookies: str = Field(..., min_length=1)
    vm_id: str | None = Field(default=None, max_length=128)
    wake_interval_sec: int | None = Field(default=None, ge=60, le=86400)
    notes: str = Field(default="", max_length=500)
    enabled: bool = True
    skip_live_check: bool = False


class AccountUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    vm_id: str | None = Field(default=None, max_length=128)
    wake_interval_sec: int | None = Field(default=None, ge=60, le=86400)
    clear_wake_interval: bool = False
    notes: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None


class CookieUpdate(BaseModel):
    cookies: str = Field(..., min_length=1)
    skip_live_check: bool = False


class BulkImportItem(BaseModel):
    id: str | None = Field(default=None, max_length=64)
    name: str | None = Field(default=None, max_length=120)
    cookies: str = Field(..., min_length=1)
    vm_id: str | None = Field(default=None, max_length=128)
    notes: str = Field(default="", max_length=500)


class BulkImportRequest(BaseModel):
    raw_lines: str | None = None
    items: list[BulkImportItem] | None = None
    prefix: str = Field(default="acc-", min_length=1, max_length=24)
    validate_live: bool = False
    wake_interval_sec: int | None = Field(default=None, ge=60, le=86400)


class BulkImportRowResult(BaseModel):
    index: int
    account_id: str | None = None
    name: str | None = None
    ok: bool
    status: AccountStatus | None = None
    error: str | None = None


class BulkImportResult(BaseModel):
    created_count: int
    failed_count: int
    results: list[BulkImportRowResult]


class AccountPublic(BaseModel):
    """Public account view returned by API/UI. NEVER includes cookies or tokens."""

    id: str
    name: str
    notes: str
    enabled: bool
    cookie_fingerprint: str
    cookie_updated_at: float
    vm_id: str | None
    status: AccountStatus
    effective_interval_sec: int
    wake_interval_sec: int | None
    last_checked_at: float | None
    last_alive_at: float | None
    last_wake_at: float | None
    next_check_at: float | None
    consecutive_failures: int
    waking_attempts: int
    last_error_code: str | None
    last_error_summary: str | None
    identity: dict[str, Any] | None = None
    created_at: float
    updated_at: float


class AccountEventPublic(BaseModel):
    id: int
    account_id: str
    event_type: str
    old_status: str | None
    new_status: str | None
    error_code: str | None
    detail: str
    latency_ms: int | None
    created_at: float


class WakeAllStatusPublic(BaseModel):
    running: bool
    cancel_requested: bool
    total: int
    completed: int
    succeeded: int
    failed: int
    current_account_id: str | None
    started_at: float | None
    finished_at: float | None


class SystemStatusPublic(BaseModel):
    circuit_state: CircuitState
    circuit_cooldown_until: float | None
    bg_concurrency_limit: int
    bg_concurrency_default: int
    bg_active: int
    interactive_concurrency: int
    default_interval_sec: int
    counts: dict[str, int]
    total_accounts: int
    wake_all: WakeAllStatusPublic


# -- Channel-Agnostic Phase 2 Contracts ---------------------------------------


class ChatEvent(BaseModel):
    kind: str
    seq: int | None = None
    text: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)


class ChatReply(BaseModel):
    account_id: str
    session_id: str | None = None
    seq: int | None = None
    text: str = ""
    resources: list[dict[str, Any]] = Field(default_factory=list)
    raw: dict[str, Any] | None = None
