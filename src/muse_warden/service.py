"""Core MuseAccountService: keep-alive state machine, bulk import, Wake All, Phase 2 chat contract."""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
import logging
import mimetypes
import os
import random
import re
import secrets
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Literal

from muse_cli.bridge import to_messages as muse_to_messages

from .alerts import AlertNotifier
from .config import Settings
from .cookies import (
    ONE_TAP_COOKIE,
    SESS_COOKIE,
    VML_COOKIE,
    CookieParseError,
    ParsedCookies,
    apply_set_cookie_headers,
    cookie_meta_from_parsed,
    finalize_cookie_dict,
    is_one_tap_ready,
    needs_one_tap_renewal,
    parse_cookies,
    split_labeled_cookie_input,
)
from .crypto import SecretBox, sanitize_error
from .db import Database, normalize_slug
from .models import (
    AccountCreate,
    AccountEventPublic,
    AccountPublic,
    AccountStatus,
    AccountUpdate,
    BulkImportItem,
    BulkImportRequest,
    BulkImportResult,
    BulkImportRowResult,
    ChatEvent,
    ChatReply,
    CircuitState,
    SystemStatusPublic,
    TestCallCapabilitiesResponse,
    TestCallEndResponse,
    TestCallHeartbeatResponse,
    TestCallStartRequest,
    TestCallStartResponse,
    TestCallState,
    TestCallStatusResponse,
    TestChatApprovalDecideResponse,
    TestChatApprovalPublic,
    TestChatCloseResponse,
    TestChatCreateResponse,
    TestChatHistoryResponse,
    TestChatLinkCardPublic,
    TestChatMediaPublic,
    TestChatMessagePublic,
    TestChatSendResponse,
    TestChatState,
    WakeAllStatusPublic,
)
from .muse_client import (
    ApprovalNotFoundError,
    BearerRejectedError,
    CookieExpiredError,
    GatewayTimeoutError,
    GatewayUpgradeAuthError,
    GatewayWakeNeededError,
    MediaNotFoundError,
    MediaTooLargeError,
    MuseClient,
    MuseClientError,
    OneTapRenewalError,
    RateLimitError,
    SendDeliveryUnknownError,
    SessionNotFoundError,
    SessionStartUnknownError,
    TransientGatewayError,
    VmSleepingError,
    VoiceCallCancelledError,
    VoiceJoinRejectedError,
    classify_media_kind,
    detect_public_media_kind,
    normalize_reaction_emojis,
    safe_media_content_type,
    sanitize_external_url,
)
from .runtime import AccountRuntime, AdaptiveLimiter, CircuitBreaker, apply_jitter, full_jitter_backoff
from .sse import EventBroker
from .voice_protocol import VoiceProtocolError, parse_offer_sdp

logger = logging.getLogger("muse_warden.service")
voice_logger = logging.getLogger("muse_warden.voice")
TOKEN_CACHE_TTL_SEC = 15 * 60
SESSION_REFRESH_INTERVAL_SEC = 12 * 3600
ONETAP_PROACTIVE_RETRY_SEC = 7200
ONETAP_REACTIVE_COOLDOWN_SEC = 1800


def _safe_json_dict(raw: Any) -> dict[str, Any]:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _opt_pos_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        fv = float(val)
    except (TypeError, ValueError):
        return None
    return fv if fv > 0 else None


class AccountNotFoundError(KeyError):
    pass


class TestChatNotFoundError(KeyError):
    pass


class TestChatInvalidStateError(ValueError):
    pass


class TestChatClosedError(TestChatInvalidStateError):
    """The chat can no longer accept sends, polls or decisions."""


class TestChatCleanupPendingError(RuntimeError):
    pass


class TestCallNotFoundError(KeyError):
    pass


class TestCallInvalidStateError(ValueError):
    pass


class TestCallConflictError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        call_id: str | None = None,
        state: str | None = None,
    ) -> None:
        super().__init__(message)
        self.call_id = call_id
        self.state = state


class TestCallStartUnknownError(MuseClientError):
    def __init__(self, message: str, *, call_id: str) -> None:
        super().__init__(message)
        self.call_id = call_id


class TestCallCleanupPendingError(RuntimeError):
    pass


@dataclass
class _HeldVoiceGateway:
    gw: Any
    lock: threading.Lock
    last_ping_at: float


@dataclass
class _VolatilePromptState:
    original_text: str
    wrapped_text: str
    bound_seq: int | None = None
    bound_message_id: str | None = None


@dataclass
class _VolatileMediaRef:
    path: str
    kind: str
    mime: str | None
    label: str
    byte_len: int | None = None


class MuseAccountService:
    """Thread/async-safe orchestrator for 30-50 isolated Muse accounts."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        secret_box: SecretBox,
        client: MuseClient,
        alerts: AlertNotifier,
        broker: EventBroker,
    ) -> None:
        self.settings = settings
        self.db = db
        self.secret_box = secret_box
        self.client = client
        self.alerts = alerts
        self.broker = broker

        self.executor = ThreadPoolExecutor(
            max_workers=settings.warden_thread_pool_workers,
            thread_name_prefix="muse-io",
        )
        self.limiter = AdaptiveLimiter(
            default_limit=settings.warden_bg_concurrency,
            interactive_limit=settings.warden_interactive_concurrency,
        )
        self.circuit = CircuitBreaker(
            min_accounts=settings.warden_cb_min_accounts,
            failure_ratio=settings.warden_cb_failure_ratio,
            window_sec=settings.warden_cb_window_sec,
            cooldown_sec=settings.warden_cb_cooldown_sec,
        )
        self._runtimes: dict[str, AccountRuntime] = {}
        self._test_chat_prompts: dict[str, _VolatilePromptState] = {}
        self._test_chat_first_sent: set[str] = set()
        self._active_test_chat_tasks: set[asyncio.Task[Any]] = set()
        self._test_chat_streams: dict[str, threading.Event] = {}
        self._max_test_chat_streams: int = 2
        self._test_chat_media: dict[str, dict[str, _VolatileMediaRef]] = {}
        self._test_chat_media_streams: dict[str, set[threading.Event]] = {}
        self._max_test_chat_media_streams: int = 3
        self._test_chat_media_max_bytes: int = 50 * 1024 * 1024
        self._active_voice_gws: dict[str, _HeldVoiceGateway] = {}
        self._active_voice_tasks: set[asyncio.Task[Any]] = set()
        self._voice_call_locks: dict[str, asyncio.Lock] = {}
        self._voice_setup_cancels: dict[str, threading.Event] = {}
        self._account_last_wake_mono: dict[str, float] = {}
        self._wake_all_task: asyncio.Task[None] | None = None
        self._wake_all_cancel = asyncio.Event()
        self._wake_all_state = WakeAllStatusPublic(
            running=False,
            cancel_requested=False,
            total=0,
            completed=0,
            succeeded=0,
            failed=0,
            current_account_id=None,
            started_at=None,
            finished_at=None,
        )

    def _runtime(self, account_id: str) -> AccountRuntime:
        rt = self._runtimes.get(account_id)
        if rt is None:
            rt = AccountRuntime()
            self._runtimes[account_id] = rt
        return rt

    def _voice_call_lock(self, call_id: str) -> asyncio.Lock:
        lk = self._voice_call_locks.get(call_id)
        if lk is None:
            lk = asyncio.Lock()
            self._voice_call_locks[call_id] = lk
        return lk

    def _prune_voice_call_locks(self) -> None:
        for cid in list(self._voice_call_locks.keys()):
            lk = self._voice_call_locks.get(cid)
            if lk is not None and not lk.locked() and self.db.get_test_voice_call(cid) is None:
                self._voice_call_locks.pop(cid, None)

    def _stop_test_chat_stream(self, chat_id: str) -> None:
        ev = self._test_chat_streams.pop(chat_id, None)
        if ev is not None:
            ev.set()
        for mev in self._test_chat_media_streams.pop(chat_id, set()):
            mev.set()

    async def shutdown(self) -> None:
        for cid in list(
            set(self._test_chat_streams.keys()) | set(self._test_chat_media_streams.keys())
        ):
            self._stop_test_chat_stream(cid)
        self._test_chat_media.clear()
        for call_id in list(self._active_voice_gws.keys()):
            held = self._active_voice_gws.pop(call_id, None)
            if held is not None:
                try:
                    held.gw.close()
                except Exception:
                    pass
        if self._wake_all_task and not self._wake_all_task.done():
            self._wake_all_cancel.set()
            self._wake_all_task.cancel()
            try:
                await self._wake_all_task
            except BaseException:
                pass
        active_tc = [
            t
            for t in (self._active_test_chat_tasks | self._active_voice_tasks)
            if not t.done()
        ]
        if active_tc:
            _, pending_tc = await asyncio.wait(active_tc, timeout=3.0)
            for t in pending_tc:
                t.cancel()
            if pending_tc:
                await asyncio.gather(*pending_tc, return_exceptions=True)
        self.executor.shutdown(wait=False, cancel_futures=True)

    async def _run_io(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self.executor, lambda: fn(*args, **kwargs))

    def _to_public(self, row: dict[str, Any]) -> AccountPublic:
        identity = None
        if row.get("identity_json"):
            try:
                identity = json.loads(row["identity_json"])
            except Exception:
                identity = None
        cookie_meta = _safe_json_dict(row.get("cookie_meta_json"))
        cookie_exp = _safe_json_dict(row.get("cookies_exp_json"))
        eff_interval = row.get("wake_interval_sec") or self.settings.warden_default_interval_sec
        return AccountPublic(
            id=row["id"],
            name=row["name"],
            notes=row["notes"],
            enabled=bool(row["enabled"]),
            cookie_fingerprint=row["cookie_fingerprint"],
            cookie_updated_at=row["cookie_updated_at"],
            cookie_rotated_at=row.get("cookie_rotated_at"),
            last_onetap_at=row.get("last_onetap_at"),
            cookie_count=int(cookie_meta.get("cookie_count") or 1),
            one_tap_ready=is_one_tap_ready(cookie_meta, cookie_exp),
            sess_expires_at=_opt_pos_float(cookie_exp.get(SESS_COOKIE)),
            onetap_expires_at=_opt_pos_float(cookie_exp.get(ONE_TAP_COOKIE)),
            vml_expires_at=_opt_pos_float(cookie_exp.get(VML_COOKIE)),
            vm_id=row["vm_id"],
            status=AccountStatus(row["status"]),
            effective_interval_sec=eff_interval,
            wake_interval_sec=row.get("wake_interval_sec"),
            last_checked_at=row.get("last_checked_at"),
            last_alive_at=row.get("last_alive_at"),
            last_wake_at=row.get("last_wake_at"),
            next_check_at=row.get("next_check_at"),
            consecutive_failures=row["consecutive_failures"],
            waking_attempts=row["waking_attempts"],
            last_error_code=row.get("last_error_code"),
            last_error_summary=row.get("last_error_summary"),
            identity=identity,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def startup_backfill_cookie_meta(self) -> int:
        """Populate non-secret cookie_meta_json for legacy accounts created before migration."""
        updated_count = 0
        for row in self.db.list_accounts():
            meta = _safe_json_dict(row.get("cookie_meta_json"))
            if "cookie_count" in meta:
                continue
            try:
                raw_cookie = self.secret_box.decrypt_str(row["cookies_enc"])
                parsed = parse_cookies(raw_cookie)
            except Exception:
                continue
            fields: dict[str, Any] = {
                "cookie_meta_json": json.dumps(cookie_meta_from_parsed(parsed), separators=(",", ":")),
            }
            if parsed.cookies_exp and not _safe_json_dict(row.get("cookies_exp_json")):
                fields["cookies_exp_json"] = json.dumps(parsed.cookies_exp, separators=(",", ":"))
            self.db.update_account(row["id"], fields)
            updated_count += 1
        return updated_count

    def list_accounts(self) -> list[AccountPublic]:
        return [self._to_public(r) for r in self.db.list_accounts()]

    def get_account_public(self, account_id: str) -> AccountPublic:
        row = self.db.get_account(account_id)
        if not row:
            raise AccountNotFoundError(account_id)
        return self._to_public(row)

    def list_events(self, account_id: str, limit: int = 50) -> list[AccountEventPublic]:
        if not self.db.get_account(account_id):
            raise AccountNotFoundError(account_id)
        return [AccountEventPublic(**ev) for ev in self.db.list_events(account_id, limit=limit)]

    def get_system_status(self) -> SystemStatusPublic:
        counts = self.db.status_counts()
        return SystemStatusPublic(
            circuit_state=self.circuit.state,
            circuit_cooldown_until=self.circuit.cooldown_until,
            bg_concurrency_limit=self.limiter.current_limit,
            bg_concurrency_default=self.limiter.default_limit,
            bg_active=self.limiter.active_bg,
            interactive_concurrency=self.settings.warden_interactive_concurrency,
            default_interval_sec=self.settings.warden_default_interval_sec,
            counts=counts,
            total_accounts=sum(counts.values()),
            wake_all=self._wake_all_state.model_copy(),
            test_chat_pending_cleanup=self.db.count_pending_test_chat_cleanups(),
            test_call_pending_cleanup=self.db.count_pending_test_voice_call_cleanups(),
        )

    async def _broadcast_account(self, row: dict[str, Any]) -> None:
        await self.broker.publish("account_updated", self._to_public(row).model_dump())
        await self.broker.publish("system_updated", self.get_system_status().model_dump())

    # -- Client Call Wrappers (Stub-Compatible Cookie Harvesting) -------------

    async def _call_fetch_access_token(
        self,
        cookies: str,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> str:
        harvest = bool(getattr(self.client, "supports_cookie_harvest", False)) and cookie_sink is not None
        if harvest:
            if timeout is not None:
                return await self._run_io(
                    self.client.fetch_access_token, cookies, timeout, cookie_sink=cookie_sink
                )
            return await self._run_io(
                self.client.fetch_access_token, cookies, cookie_sink=cookie_sink
            )
        if timeout is not None:
            return await self._run_io(self.client.fetch_access_token, cookies, timeout)
        return await self._run_io(self.client.fetch_access_token, cookies)

    async def _call_fetch_session_info(
        self,
        cookies: str,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> dict[str, Any]:
        harvest = bool(getattr(self.client, "supports_cookie_harvest", False)) and cookie_sink is not None
        if harvest:
            if timeout is not None:
                return await self._run_io(
                    self.client.fetch_session_info, cookies, timeout, cookie_sink=cookie_sink
                )
            return await self._run_io(
                self.client.fetch_session_info, cookies, cookie_sink=cookie_sink
            )
        if timeout is not None:
            return await self._run_io(self.client.fetch_session_info, cookies, timeout)
        return await self._run_io(self.client.fetch_session_info, cookies)

    async def _call_fetch_hatch_token(
        self,
        cookies: str,
        access_token: str,
        vm_id: str,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> str:
        harvest = bool(getattr(self.client, "supports_cookie_harvest", False)) and cookie_sink is not None
        if harvest:
            if timeout is not None:
                return await self._run_io(
                    self.client.fetch_hatch_token,
                    cookies,
                    access_token,
                    vm_id,
                    timeout,
                    cookie_sink=cookie_sink,
                )
            return await self._run_io(
                self.client.fetch_hatch_token,
                cookies,
                access_token,
                vm_id,
                cookie_sink=cookie_sink,
            )
        if timeout is not None:
            return await self._run_io(
                self.client.fetch_hatch_token, cookies, access_token, vm_id, timeout
            )
        return await self._run_io(
            self.client.fetch_hatch_token, cookies, access_token, vm_id
        )

    async def _call_wake_vm(
        self,
        cookies: str,
        access_token: str,
        vm_id: str,
        retry_count: int = 0,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> dict[str, Any]:
        harvest = bool(getattr(self.client, "supports_cookie_harvest", False)) and cookie_sink is not None
        if harvest:
            if timeout is not None:
                return await self._run_io(
                    self.client.wake_vm,
                    cookies,
                    access_token,
                    vm_id,
                    retry_count,
                    timeout,
                    cookie_sink=cookie_sink,
                )
            return await self._run_io(
                self.client.wake_vm,
                cookies,
                access_token,
                vm_id,
                retry_count,
                cookie_sink=cookie_sink,
            )
        if timeout is not None:
            return await self._run_io(
                self.client.wake_vm, cookies, access_token, vm_id, retry_count, timeout
            )
        return await self._run_io(
            self.client.wake_vm, cookies, access_token, vm_id, retry_count
        )

    def _persist_cookie_jar(
        self,
        row: dict[str, Any],
        parsed: ParsedCookies,
        *,
        one_tap_renewed: bool = False,
        session_checked: bool = False,
        event_type: str | None = None,
        event_detail: str = "",
    ) -> str:
        """Persist rotated or One-Tap-renewed cookies without clobbering concurrent user edits."""
        account_id = row["id"]
        latest = self.db.get_account(account_id)
        if latest is None:
            return parsed.cookie_header
        if latest["cookie_fingerprint"] != row["cookie_fingerprint"]:
            # Another coroutine or manual update replaced cookies concurrently.
            row.update(latest)
            fresh_cookies = self.secret_box.decrypt_str(latest["cookies_enc"])
            row["_decrypted_cookies"] = fresh_cookies
            return fresh_cookies

        now = time.time()
        fp_changed = parsed.fingerprint != row["cookie_fingerprint"]
        fields: dict[str, Any] = {
            "cookies_enc": self.secret_box.encrypt_str(parsed.cookie_header),
            "cookie_fingerprint": parsed.fingerprint,
            "cookies_exp_json": json.dumps(parsed.cookies_exp, separators=(",", ":")),
            "cookie_meta_json": json.dumps(cookie_meta_from_parsed(parsed), separators=(",", ":")),
        }
        if fp_changed or one_tap_renewed:
            fields["cookie_rotated_at"] = now
        if one_tap_renewed:
            fields["last_onetap_at"] = now
            fields["cached_tokens_enc"] = None
        if session_checked:
            fields["last_session_check_at"] = now

        updated = self.db.update_account(account_id, fields)
        if updated is not None:
            row.update(updated)
            row["_decrypted_cookies"] = parsed.cookie_header
        if event_type:
            self.db.append_event(
                account_id,
                event_type=event_type,
                old_status=row.get("status"),
                new_status=row.get("status"),
                detail=sanitize_error(event_detail, max_len=180),
            )
        return parsed.cookie_header

    # -- Live Cookie Validation + CRUD ----------------------------------------

    async def _validate_cookie_live(
        self,
        parsed_or_header: ParsedCookies | str,
        known_vm_id: str | None = None,
    ) -> tuple[str | None, str | None, ParsedCookies]:
        """Validate cookies via /api/auth/check and try discovering vm_id, harvesting Set-Cookie."""
        parsed = (
            parsed_or_header
            if isinstance(parsed_or_header, ParsedCookies)
            else parse_cookies(parsed_or_header)
        )
        cur_cookies = dict(parsed.cookies)
        cur_exp = dict(parsed.cookies_exp)
        harvested: list[str] = []

        def _sink(items: list[str]) -> None:
            harvested.extend(items)

        async with self.limiter.interactive_slot():
            try:
                access_token = await self._call_fetch_access_token(
                    parsed.cookie_header, cookie_sink=_sink
                )
            except RateLimitError as exc:
                await self.limiter.on_rate_limit(exc.retry_after_sec)
                raise

            if harvested:
                apply_set_cookie_headers(cur_cookies, cur_exp, harvested, ignore_deletions=True)
                harvested.clear()
                parsed = finalize_cookie_dict(cur_cookies, cur_exp)

            vm_id = known_vm_id
            if not vm_id:
                try:
                    info = await self._call_fetch_session_info(
                        parsed.cookie_header, cookie_sink=_sink
                    )
                    vm_id = info.get("vm_id")
                except VmSleepingError:
                    # Cookie is valid even if VM is currently asleep.
                    vm_id = None
                except RateLimitError as rl_exc:
                    await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                    raise
                except TransientGatewayError:
                    vm_id = None
                finally:
                    if harvested:
                        apply_set_cookie_headers(
                            cur_cookies, cur_exp, harvested, ignore_deletions=True
                        )
                        harvested.clear()
                        parsed = finalize_cookie_dict(cur_cookies, cur_exp)
            return access_token, vm_id, parsed

    @staticmethod
    def _unpack_validation_result(
        res: tuple[Any, ...], fallback_parsed: ParsedCookies
    ) -> tuple[str | None, str | None, ParsedCookies]:
        if len(res) >= 3 and isinstance(res[2], ParsedCookies):
            return res[0], res[1], res[2]
        return res[0], res[1], fallback_parsed

    async def create_or_upsert_account(
        self, data: AccountCreate
    ) -> tuple[AccountPublic, Literal["created", "updated"]]:
        extracted_label, cookie_body = split_labeled_cookie_input(data.cookies)
        parsed = parse_cookies(cookie_body)
        explicit_name = (data.name or "").strip() or (extracted_label or "").strip()
        explicit_id = normalize_slug(data.id) if (data.id and data.id.strip()) else None
        vm_id = data.vm_id.strip() if (data.vm_id and data.vm_id.strip()) else None

        matched: dict[str, Any] | None = None
        if data.upsert_existing:
            if explicit_id:
                matched = self.db.get_account(explicit_id)
            if matched is None and explicit_name:
                matched = self.db.get_account_by_name_or_id(explicit_name)
        elif explicit_id and self.db.get_account(explicit_id):
            raise ValueError(f"Account `{explicit_id}` already exists.")

        access_token: str | None = None
        cached_tokens_enc = None
        if not data.skip_live_check:
            access_token, discovered_vm, parsed = self._unpack_validation_result(
                await self._validate_cookie_live(
                    parsed, vm_id or (matched.get("vm_id") if matched else None)
                ),
                parsed,
            )
            vm_id = vm_id or discovered_vm
            if access_token:
                cached_tokens_enc = self.secret_box.encrypt_json(
                    {
                        "access_token": access_token,
                        "hatch_token": None,
                        "vm_id": vm_id,
                        "fetched_at": time.time(),
                    }
                )

        if data.upsert_existing and matched is None and vm_id:
            matched = self.db.get_account_by_vm_id(vm_id)

        if data.upsert_existing and matched is not None:
            updated_pub = await self._apply_cookie_update_locked(
                matched["id"],
                None,
                parsed,
                access_token=access_token,
                discovered_vm=vm_id,
                live_checked=not data.skip_live_check,
                event_type="COOKIE_UPDATED",
                broadcast=True,
            )
            return updated_pub, "updated"

        account_id = explicit_id or self.db.next_available_slug("acc-")
        if self.db.get_account(account_id):
            raise ValueError(f"Account `{account_id}` already exists.")

        init_status = AccountStatus.NEW.value if data.enabled else AccountStatus.DISABLED.value
        now = time.time()
        next_check = now + random.uniform(1.0, 5.0) if data.enabled else None
        record = {
            "id": account_id,
            "name": explicit_name or account_id,
            "notes": data.notes.strip(),
            "enabled": data.enabled,
            "cookies_enc": self.secret_box.encrypt_str(parsed.cookie_header),
            "cookie_fingerprint": parsed.fingerprint,
            "cookie_updated_at": now,
            "cookies_exp_json": json.dumps(parsed.cookies_exp, separators=(",", ":")),
            "cookie_meta_json": json.dumps(cookie_meta_from_parsed(parsed), separators=(",", ":")),
            "cookie_rotated_at": None,
            "last_onetap_at": now if parsed.has_one_tap else None,
            "last_session_check_at": now if not data.skip_live_check else None,
            "vm_id": vm_id,
            "node_id": secrets.token_hex(8),
            "cached_tokens_enc": cached_tokens_enc,
            "status": init_status,
            "wake_interval_sec": data.wake_interval_sec,
            "next_check_at": next_check,
        }
        row = self.db.create_account(record)
        self.db.append_event(
            account_id,
            event_type="ACCOUNT_CREATED",
            new_status=init_status,
            detail=f"cookie_fp={parsed.fingerprint} one_tap={parsed.has_one_tap} live_check={not data.skip_live_check}",
        )
        await self._broadcast_account(row)
        return self._to_public(row), "created"

    async def create_account(self, data: AccountCreate) -> AccountPublic:
        acc, _ = await self.create_or_upsert_account(data)
        return acc

    async def update_account(self, account_id: str, data: AccountUpdate) -> AccountPublic:
        async with self._runtime(account_id).lock:
            existing = self.db.get_account(account_id)
            if not existing:
                raise AccountNotFoundError(account_id)

            fields: dict[str, Any] = {}
            if data.name is not None:
                fields["name"] = data.name.strip()
            if data.vm_id is not None:
                cleaned_vm = data.vm_id.strip()
                fields["vm_id"] = cleaned_vm or None
            if data.clear_wake_interval:
                fields["wake_interval_sec"] = None
            elif data.wake_interval_sec is not None:
                fields["wake_interval_sec"] = data.wake_interval_sec
            if data.notes is not None:
                fields["notes"] = data.notes.strip()
            if data.enabled is not None and data.enabled != existing["enabled"]:
                fields["enabled"] = data.enabled
                if not data.enabled:
                    fields["status"] = AccountStatus.DISABLED.value
                    fields["next_check_at"] = None
                else:
                    fields["status"] = (
                        AccountStatus.COOKIE_EXPIRED.value
                        if existing["status"] == AccountStatus.COOKIE_EXPIRED.value
                        else AccountStatus.NEW.value
                    )
                    if fields["status"] != AccountStatus.COOKIE_EXPIRED.value:
                        fields["next_check_at"] = time.time() + random.uniform(1.0, 4.0)

            updated = self.db.update_account(account_id, fields)
            if updated is None:
                raise AccountNotFoundError(account_id)
        await self._broadcast_account(updated)
        return self._to_public(updated)

    async def _apply_cookie_update_locked(
        self,
        account_id: str,
        expected_node_id: str | None,
        parsed: ParsedCookies,
        *,
        access_token: str | None,
        discovered_vm: str | None,
        live_checked: bool,
        event_type: str = "COOKIE_UPDATED",
        broadcast: bool = True,
    ) -> AccountPublic:
        rt = self._runtime(account_id)
        async with rt.lock:
            latest = self.db.get_account(account_id)
            if not latest or (expected_node_id is not None and latest["node_id"] != expected_node_id):
                raise AccountNotFoundError(account_id)

            vm_id = latest.get("vm_id") or discovered_vm
            cached_tokens_enc = None
            if access_token:
                cached_tokens_enc = self.secret_box.encrypt_json(
                    {
                        "access_token": access_token,
                        "hatch_token": None,
                        "vm_id": vm_id,
                        "fetched_at": time.time(),
                    }
                )

            now = time.time()
            rt.onetap_backoff_until = 0.0
            new_status = AccountStatus.NEW.value if latest["enabled"] else AccountStatus.DISABLED.value
            try:
                alert_state = json.loads(latest.get("alert_state_json") or "{}")
            except Exception:
                alert_state = {}
            alert_state.pop("active_alert", None)
            alert_state.pop("pending_alert", None)

            updated = self.db.update_account(
                account_id,
                {
                    "cookies_enc": self.secret_box.encrypt_str(parsed.cookie_header),
                    "cookie_fingerprint": parsed.fingerprint,
                    "cookie_updated_at": now,
                    "cookies_exp_json": json.dumps(parsed.cookies_exp, separators=(",", ":")),
                    "cookie_meta_json": json.dumps(cookie_meta_from_parsed(parsed), separators=(",", ":")),
                    "cookie_rotated_at": None,
                    "last_onetap_at": now if parsed.has_one_tap else None,
                    "last_session_check_at": now if live_checked else None,
                    "vm_id": vm_id,
                    "cached_tokens_enc": cached_tokens_enc,
                    "status": new_status,
                    "consecutive_failures": 0,
                    "waking_attempts": 0,
                    "last_error_code": None,
                    "last_error_summary": None,
                    "alert_state_json": json.dumps(alert_state),
                    "next_check_at": now + random.uniform(1.0, 4.0) if latest["enabled"] else None,
                },
            )
            if updated is None:
                raise AccountNotFoundError(account_id)
            self.db.append_event(
                account_id,
                event_type=event_type,
                old_status=latest["status"],
                new_status=new_status,
                detail=f"cookie_fp={parsed.fingerprint} one_tap={parsed.has_one_tap} live_check={live_checked}",
            )
            self.db.reset_test_chat_cleanups_for_account(account_id, now)
            self.db.reset_test_voice_call_cleanups_for_account(account_id, now)
        if broadcast:
            await self._broadcast_account(updated)
        return self._to_public(updated)

    async def update_cookie(self, account_id: str, raw_cookies: str, skip_live_check: bool = False) -> AccountPublic:
        existing = self.db.get_account(account_id)
        if not existing:
            raise AccountNotFoundError(account_id)

        expected_node_id = existing["node_id"]
        parsed = parse_cookies(raw_cookies)
        discovered_vm = None
        access_token = None
        if not skip_live_check:
            access_token, discovered_vm, parsed = self._unpack_validation_result(
                await self._validate_cookie_live(parsed, existing.get("vm_id")), parsed
            )

        return await self._apply_cookie_update_locked(
            account_id,
            expected_node_id,
            parsed,
            access_token=access_token,
            discovered_vm=discovered_vm,
            live_checked=not skip_live_check,
        )

    async def delete_account(self, account_id: str) -> bool:
        for vcall in self.db.list_test_voice_calls_for_account(account_id):
            if vcall["state"] in (
                TestCallState.ENDING_CALL.value,
                TestCallState.DELETING_SESSION.value,
            ):
                await self._run_voice_cleanup_fresh(
                    vcall["call_id"], allow_wake=True, interactive=True
                )
        async with self._runtime(account_id).lock:
            existing = self.db.get_account(account_id)
            if not existing:
                return False
            pending_chats = self.db.list_test_chat_sessions_for_account(account_id)
            for sess in pending_chats:
                cid = sess["chat_id"]
                if sess["state"] == TestChatState.NEW.value:
                    self.db.delete_test_chat_session(
                        cid, expected_states=(TestChatState.NEW.value,)
                    )
                    self._clear_test_chat_ram(cid)
                elif sess["state"] in (TestChatState.ACTIVE.value, TestChatState.CLOSING.value) and sess.get("muse_session_id"):
                    self.db.update_test_chat_session(
                        cid,
                        {"state": TestChatState.CLOSING.value, "next_cleanup_at": time.time()},
                    )
                    self._clear_test_chat_ram(cid)
                    await self._attempt_remote_delete_locked(
                        cid,
                        existing,
                        target_vm_id=sess["vm_id"],
                        muse_session_id=sess["muse_session_id"],
                        allow_wake=True,
                    )
            remaining = self.db.list_test_chat_sessions_for_account(account_id)
            if remaining:
                raise TestChatCleanupPendingError(
                    f"Account `{account_id}` still has {len(remaining)} pending Test Chat cleanup(s) on muse.ai."
                )
            remaining_calls = self.db.list_test_voice_calls_for_account(account_id)
            if remaining_calls:
                active_calls = [
                    c
                    for c in remaining_calls
                    if c["state"]
                    in (TestCallState.STARTING.value, TestCallState.ACTIVE.value)
                ]
                if active_calls:
                    raise TestCallCleanupPendingError(
                        f"Account `{account_id}` has an active Test Call; hang up first."
                    )
                raise TestCallCleanupPendingError(
                    f"Account `{account_id}` still has {len(remaining_calls)} pending Test Call cleanup(s) on muse.ai."
                )
            deleted = self.db.delete_account(account_id)
        if deleted:
            self._runtimes.pop(account_id, None)
            await self.broker.publish("account_deleted", {"id": account_id})
            await self.broker.publish("system_updated", self.get_system_status().model_dump())
        return deleted

    async def bulk_import(self, req: BulkImportRequest) -> BulkImportResult:
        items: list[BulkImportItem] = list(req.items or [])
        if req.raw_lines:
            for line in req.raw_lines.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped[0] in ("{", "["):
                    items.append(BulkImportItem(cookies=stripped))
                else:
                    lbl, body = split_labeled_cookie_input(stripped)
                    if lbl:
                        items.append(BulkImportItem(name=lbl, cookies=body))
                    else:
                        items.append(BulkImportItem(cookies=stripped))

        if not items:
            raise ValueError("No valid import items provided.")

        results: list[BulkImportRowResult] = []
        created_count = 0
        updated_count = 0
        failed_count = 0
        total = len(items)
        now = time.time()
        interval = req.wake_interval_sec or self.settings.warden_default_interval_sec

        for idx, item in enumerate(items):
            try:
                parsed = parse_cookies(item.cookies)
                vm_id = item.vm_id.strip() if item.vm_id else None
                matched: dict[str, Any] | None = None

                if req.upsert_existing:
                    if item.id:
                        matched = self.db.get_account(normalize_slug(item.id))
                    if matched is None and item.name:
                        matched = self.db.get_account_by_name_or_id(item.name)

                need_live = bool(
                    req.validate_live or (req.upsert_existing and matched is None and not vm_id)
                )
                access_token: str | None = None
                cached_tokens_enc = None
                if need_live:
                    access_token, discovered_vm, parsed = self._unpack_validation_result(
                        await self._validate_cookie_live(
                            parsed, vm_id or (matched.get("vm_id") if matched else None)
                        ),
                        parsed,
                    )
                    vm_id = vm_id or discovered_vm
                    if access_token:
                        cached_tokens_enc = self.secret_box.encrypt_json(
                            {
                                "access_token": access_token,
                                "hatch_token": None,
                                "vm_id": vm_id,
                                "fetched_at": time.time(),
                            }
                        )

                if req.upsert_existing and matched is None and vm_id:
                    matched = self.db.get_account_by_vm_id(vm_id)

                if req.upsert_existing and matched is not None:
                    updated_pub = await self._apply_cookie_update_locked(
                        matched["id"],
                        None,
                        parsed,
                        access_token=access_token,
                        discovered_vm=vm_id,
                        live_checked=need_live,
                        event_type="BULK_COOKIE_UPDATED",
                        broadcast=False,
                    )
                    updated_count += 1
                    results.append(
                        BulkImportRowResult(
                            index=idx,
                            account_id=updated_pub.id,
                            name=updated_pub.name,
                            ok=True,
                            status=updated_pub.status,
                            action="updated",
                        )
                    )
                    continue

                account_id = (
                    normalize_slug(item.id)
                    if item.id
                    else self.db.next_available_slug(req.prefix)
                )
                if self.db.get_account(account_id):
                    raise ValueError(f"Account `{account_id}` already exists.")
                acc_name = (item.name or account_id).strip()
                # Stagger initial check across the interval to prevent a 50-account stampede
                stagger = (idx / max(1, total)) * interval + random.uniform(1.0, 10.0)
                row = self.db.create_account(
                    {
                        "id": account_id,
                        "name": acc_name,
                        "notes": item.notes.strip(),
                        "enabled": True,
                        "cookies_enc": self.secret_box.encrypt_str(parsed.cookie_header),
                        "cookie_fingerprint": parsed.fingerprint,
                        "cookie_updated_at": now,
                        "cookies_exp_json": json.dumps(parsed.cookies_exp, separators=(",", ":")),
                        "cookie_meta_json": json.dumps(cookie_meta_from_parsed(parsed), separators=(",", ":")),
                        "cookie_rotated_at": None,
                        "last_onetap_at": now if parsed.has_one_tap else None,
                        "last_session_check_at": now if need_live else None,
                        "vm_id": vm_id,
                        "node_id": secrets.token_hex(8),
                        "cached_tokens_enc": cached_tokens_enc,
                        "status": AccountStatus.NEW.value,
                        "wake_interval_sec": req.wake_interval_sec,
                        "next_check_at": now + stagger,
                    }
                )
                self.db.append_event(
                    account_id,
                    event_type="BULK_IMPORTED",
                    new_status=AccountStatus.NEW.value,
                    detail=f"cookie_fp={parsed.fingerprint} one_tap={parsed.has_one_tap}",
                )
                created_count += 1
                results.append(
                    BulkImportRowResult(
                        index=idx,
                        account_id=row["id"],
                        name=row["name"],
                        ok=True,
                        status=AccountStatus(row["status"]),
                        action="created",
                    )
                )
            except RateLimitError as rl_exc:
                failed_count += 1
                results.append(
                    BulkImportRowResult(
                        index=idx,
                        name=item.name,
                        ok=False,
                        error=f"Rate limited (HTTP 429, retry_after={rl_exc.retry_after_sec}s): stopped remaining rows",
                    )
                )
                for rem_idx in range(idx + 1, total):
                    failed_count += 1
                    results.append(
                        BulkImportRowResult(
                            index=rem_idx,
                            name=items[rem_idx].name,
                            ok=False,
                            error="Skipped due to upstream HTTP 429 cooldown",
                        )
                    )
                break
            except (CookieParseError, CookieExpiredError, ValueError, Exception) as exc:
                failed_count += 1
                results.append(
                    BulkImportRowResult(
                        index=idx,
                        name=item.name,
                        ok=False,
                        error=sanitize_error(str(exc)),
                    )
                )

        if created_count or updated_count:
            await self.broker.publish(
                "accounts_reloaded", {"created": created_count, "updated": updated_count}
            )
            await self.broker.publish("system_updated", self.get_system_status().model_dump())

        return BulkImportResult(
            created_count=created_count,
            updated_count=updated_count,
            failed_count=failed_count,
            results=results,
        )

    # -- Token Cache & Protocol Execution -------------------------------------

    def _load_cached_tokens(self, row: dict[str, Any]) -> dict[str, Any] | None:
        enc = row.get("cached_tokens_enc")
        if not enc:
            return None
        try:
            data = self.secret_box.decrypt_json(enc)
            if time.time() - float(data.get("fetched_at", 0)) < TOKEN_CACHE_TTL_SEC:
                return data
        except Exception:
            pass
        return None

    def _token_cache_diag(self, row: dict[str, Any]) -> tuple[bool, float | None]:
        cached = self._load_cached_tokens(row)
        if not cached:
            return False, None
        age = round(max(0.0, time.time() - float(cached.get("fetched_at", 0))), 1)
        return True, age

    def _since_last_wake_str(self, account_id: str) -> str:
        ts = self._account_last_wake_mono.get(account_id)
        if ts is None:
            return "none"
        return f"{max(0.0, time.monotonic() - ts):.1f}s"

    async def _resolve_tokens(
        self,
        row: dict[str, Any],
        cookies: str,
        force_refresh: bool = False,
        need_hatch: bool = True,
        target_vm_id: str | None = None,
        timeout: float | None = None,
    ) -> tuple[str, str | None, str | None, bool]:
        """Return (access_token, hatch_token, vm_id, used_cached_access_token)."""
        account_id = row["id"]
        rt = self._runtime(account_id)
        now = time.time()

        cur_cookies_str = row.get("_decrypted_cookies") or cookies
        try:
            parsed_init = parse_cookies(cur_cookies_str)
            cookies_map = dict(parsed_init.cookies)
        except CookieParseError:
            cookies_map = {}
        cookies_exp: dict[str, int] = {
            str(k): int(float(v))
            for k, v in _safe_json_dict(row.get("cookies_exp_json")).items()
            if _opt_pos_float(v) is not None
        }

        harvested: list[str] = []
        session_checked = False
        cookies_dirty = False

        def _sink(items: list[str]) -> None:
            harvested.extend(items)

        def _flush_harvest(*, persist: bool = False) -> None:
            nonlocal cur_cookies_str, cookies_dirty
            if harvested:
                if apply_set_cookie_headers(
                    cookies_map, cookies_exp, harvested, ignore_deletions=True
                ):
                    cookies_dirty = True
                    if cookies_map.get(SESS_COOKIE):
                        cur_cookies_str = finalize_cookie_dict(
                            cookies_map, cookies_exp
                        ).cookie_header
                harvested.clear()
            if persist and (cookies_dirty or session_checked):
                if cookies_dirty and cookies_map.get(SESS_COOKIE):
                    new_parsed = finalize_cookie_dict(cookies_map, cookies_exp)
                    cur_cookies_str = self._persist_cookie_jar(
                        row,
                        new_parsed,
                        session_checked=session_checked,
                    )
                    cookies_dirty = False
                elif session_checked:
                    self.db.update_account(account_id, {"last_session_check_at": time.time()})
                    row["last_session_check_at"] = time.time()

        cached = None if force_refresh else self._load_cached_tokens(row)
        vm_id = target_vm_id if target_vm_id is not None else row.get("vm_id")
        access_token = cached.get("access_token") if cached else None
        hatch_token = cached.get("hatch_token") if cached else None

        if cached and vm_id and cached.get("vm_id") != vm_id:
            access_token = None
            hatch_token = None

        # 1) Proactive Native One-Tap silent renewal (5d age / <15d sess / <30d one-tap)
        last_mint = row.get("last_onetap_at") or row.get("cookie_updated_at")
        if (
            hasattr(self.client, "renew_one_tap")
            and now >= rt.onetap_backoff_until
            and needs_one_tap_renewal(cookies_map, cookies_exp, last_mint_at=last_mint, now=now)
        ):
            try:
                ot_res = await self._run_io(
                    self.client.renew_one_tap, dict(cookies_map), dict(cookies_exp), timeout
                )
                new_parsed = ot_res["parsed"]
                cur_cookies_str = self._persist_cookie_jar(
                    row,
                    new_parsed,
                    one_tap_renewed=True,
                    event_type="ONETAP_RENEWED",
                    event_detail=f"mode=proactive fp={new_parsed.fingerprint}",
                )
                cookies_map = dict(new_parsed.cookies)
                cookies_exp = dict(new_parsed.cookies_exp)
                access_token = None
                hatch_token = None
            except Exception as ot_exc:
                rt.onetap_backoff_until = time.time() + ONETAP_PROACTIVE_RETRY_SEC
                logger.warning(
                    "Proactive One-Tap renewal skipped for %s: %s",
                    account_id,
                    sanitize_error(str(ot_exc)),
                )
                self.db.append_event(
                    account_id,
                    event_type="ONETAP_WARN",
                    old_status=row.get("status"),
                    new_status=row.get("status"),
                    detail=f"proactive failed: {sanitize_error(str(ot_exc), max_len=140)}",
                )

        reactive_attempted = False

        async def _try_reactive_onetap(reason: str) -> bool:
            nonlocal reactive_attempted, cur_cookies_str, cookies_map, cookies_exp, access_token, hatch_token
            if reactive_attempted or not hasattr(self.client, "renew_one_tap"):
                return False
            if not cookies_map.get(ONE_TAP_COOKIE) or time.time() < rt.onetap_backoff_until:
                return False
            reactive_attempted = True
            try:
                ot_res = await self._run_io(
                    self.client.renew_one_tap, dict(cookies_map), dict(cookies_exp), timeout
                )
            except OneTapRenewalError as ot_exc:
                rt.onetap_backoff_until = time.time() + ONETAP_REACTIVE_COOLDOWN_SEC
                self.db.append_event(
                    account_id,
                    event_type="ONETAP_FAILED",
                    old_status=row.get("status"),
                    new_status=row.get("status"),
                    detail=f"reactive ({reason}): {sanitize_error(str(ot_exc), max_len=140)}",
                )
                return False
            # Propagate transient/rate-limit errors so proxy hiccups don't mark account expired.
            new_parsed = ot_res["parsed"]
            cur_cookies_str = self._persist_cookie_jar(
                row,
                new_parsed,
                one_tap_renewed=True,
                event_type="ONETAP_RENEWED",
                event_detail=f"mode=reactive_401 trigger={reason} fp={new_parsed.fingerprint}",
            )
            cookies_map = dict(new_parsed.cookies)
            cookies_exp = dict(new_parsed.cookies_exp)
            access_token = None
            hatch_token = None
            return True

        used_cached_access_token = bool(access_token)
        updated_cache = False

        try:
            if not access_token:
                try:
                    access_token = await self._call_fetch_access_token(
                        cur_cookies_str, timeout, cookie_sink=_sink
                    )
                except CookieExpiredError:
                    if not await _try_reactive_onetap("auth/check"):
                        raise
                    access_token = await self._call_fetch_access_token(
                        cur_cookies_str, timeout, cookie_sink=_sink
                    )
                _flush_harvest(persist=False)
                used_cached_access_token = False
                updated_cache = True

            need_periodic_session = (
                bool(vm_id)
                and target_vm_id is None
                and not used_cached_access_token
                and bool(getattr(self.client, "supports_cookie_harvest", False))
                and (time.time() - float(row.get("last_session_check_at") or 0) >= SESSION_REFRESH_INTERVAL_SEC)
            )

            if not vm_id:
                try:
                    info = await self._call_fetch_session_info(
                        cur_cookies_str, timeout, cookie_sink=_sink
                    )
                except CookieExpiredError:
                    if not await _try_reactive_onetap("api/session"):
                        raise
                    info = await self._call_fetch_session_info(
                        cur_cookies_str, timeout, cookie_sink=_sink
                    )
                finally:
                    _flush_harvest(persist=False)
                session_checked = True
                vm_id = info["vm_id"]
                if target_vm_id is None:
                    self.db.update_account(account_id, {"vm_id": vm_id})
                    row["vm_id"] = vm_id
                updated_cache = True
            elif need_periodic_session:
                try:
                    info = await self._call_fetch_session_info(
                        cur_cookies_str, timeout, cookie_sink=_sink
                    )
                    session_checked = True
                    new_vm = info.get("vm_id")
                    if new_vm and new_vm != vm_id:
                        vm_id = new_vm
                        self.db.update_account(account_id, {"vm_id": vm_id})
                        row["vm_id"] = vm_id
                        updated_cache = True
                except VmSleepingError:
                    # Keep known vm_id; harvested Set-Cookie still persisted in finally!
                    session_checked = True
                except CookieExpiredError:
                    if await _try_reactive_onetap("api/session_periodic"):
                        try:
                            info = await self._call_fetch_session_info(
                                cur_cookies_str, timeout, cookie_sink=_sink
                            )
                            session_checked = True
                            if info.get("vm_id") and info["vm_id"] != vm_id:
                                vm_id = info["vm_id"]
                                self.db.update_account(account_id, {"vm_id": vm_id})
                                row["vm_id"] = vm_id
                            access_token = await self._call_fetch_access_token(
                                cur_cookies_str, timeout, cookie_sink=_sink
                            )
                            hatch_token = None
                            updated_cache = True
                        except VmSleepingError:
                            session_checked = True
                    else:
                        raise
                except (RateLimitError, TransientGatewayError):
                    pass
                finally:
                    _flush_harvest(persist=False)

            if need_hatch and not hatch_token:
                try:
                    hatch_token = await self._call_fetch_hatch_token(
                        cur_cookies_str, access_token, vm_id, timeout, cookie_sink=_sink
                    )
                except BearerRejectedError as exc:
                    if not used_cached_access_token:
                        raise TransientGatewayError(
                            f"hatch/token rejected freshly issued Bearer token: {exc}"
                        ) from exc
                    # Cached Bearer access_token may have been revoked early: verify real cookie once
                    self.db.update_account(account_id, {"cached_tokens_enc": None})
                    try:
                        access_token = await self._call_fetch_access_token(
                            cur_cookies_str, timeout, cookie_sink=_sink
                        )
                    except CookieExpiredError:
                        if not await _try_reactive_onetap("auth/check_retry"):
                            raise
                        access_token = await self._call_fetch_access_token(
                            cur_cookies_str, timeout, cookie_sink=_sink
                        )
                    _flush_harvest(persist=False)
                    used_cached_access_token = False
                    try:
                        hatch_token = await self._call_fetch_hatch_token(
                            cur_cookies_str, access_token, vm_id, timeout, cookie_sink=_sink
                        )
                    except BearerRejectedError as retry_exc:
                        raise TransientGatewayError(
                            f"hatch/token rejected refreshed Bearer token: {retry_exc}"
                        ) from retry_exc
                _flush_harvest(persist=False)
                updated_cache = True

            if updated_cache and (target_vm_id is None or target_vm_id == row.get("vm_id")):
                enc = self.secret_box.encrypt_json(
                    {
                        "access_token": access_token,
                        "hatch_token": hatch_token,
                        "vm_id": vm_id,
                        "fetched_at": time.time(),
                    }
                )
                self.db.update_account(account_id, {"cached_tokens_enc": enc})
        finally:
            _flush_harvest(persist=True)

        return access_token, hatch_token, vm_id, used_cached_access_token

    async def _wake_vm_safe(
        self,
        account_id: str,
        cookies: str,
        vm_id: str,
        access_token: str,
        used_cached_access_token: bool,
        retry_count: int = 0,
        timeout: float | None = None,
        row: dict[str, Any] | None = None,
    ) -> str:
        """Call wake_vm, refreshing a stale cached Bearer token once before blaming cookie."""
        harvested: list[str] = []

        def _sink(items: list[str]) -> None:
            harvested.extend(items)

        def _persist_harvest() -> None:
            if not harvested or row is None:
                harvested.clear()
                return
            cur_str = row.get("_decrypted_cookies") or cookies
            try:
                p = parse_cookies(cur_str)
            except CookieParseError:
                harvested.clear()
                return
            ck = dict(p.cookies)
            ce = {
                str(k): int(float(v))
                for k, v in _safe_json_dict(row.get("cookies_exp_json")).items()
                if _opt_pos_float(v) is not None
            }
            changed = apply_set_cookie_headers(ck, ce, harvested, ignore_deletions=True)
            harvested.clear()
            if changed and ck.get(SESS_COOKIE):
                self._persist_cookie_jar(row, finalize_cookie_dict(ck, ce))

        cur_cookies = (row.get("_decrypted_cookies") if row is not None else None) or cookies
        try:
            await self._call_wake_vm(
                cur_cookies, access_token, vm_id, retry_count, timeout, cookie_sink=_sink
            )
            _persist_harvest()
            self._account_last_wake_mono[account_id] = time.monotonic()
            return access_token
        except BearerRejectedError as exc:
            if not used_cached_access_token:
                raise TransientGatewayError(
                    f"wake_vm rejected freshly issued Bearer token: {exc}"
                ) from exc
            self.db.update_account(account_id, {"cached_tokens_enc": None})
            fresh_token = await self._call_fetch_access_token(
                cur_cookies, timeout, cookie_sink=_sink
            )
            _persist_harvest()
            cur_cookies = (row.get("_decrypted_cookies") if row is not None else None) or cur_cookies
            enc = self.secret_box.encrypt_json(
                {
                    "access_token": fresh_token,
                    "hatch_token": None,
                    "vm_id": vm_id,
                    "fetched_at": time.time(),
                }
            )
            self.db.update_account(account_id, {"cached_tokens_enc": enc})
            try:
                await self._call_wake_vm(
                    cur_cookies, fresh_token, vm_id, retry_count, timeout, cookie_sink=_sink
                )
                _persist_harvest()
            except BearerRejectedError as retry_exc:
                raise TransientGatewayError(
                    f"wake_vm rejected refreshed Bearer token: {retry_exc}"
                ) from retry_exc
            self._account_last_wake_mono[account_id] = time.monotonic()
            return fresh_token

    def _commit_probe_update(
        self,
        account_id: str,
        expected_fp: str,
        fields: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Commit probe state only if account still exists and cookie_fingerprint has not changed."""
        latest = self.db.get_account(account_id)
        if latest is None:
            logger.info("Discarding probe result for deleted account %s", account_id)
            return None
        if latest["cookie_fingerprint"] != expected_fp:
            logger.info(
                "Discarding stale probe result for %s (cookie fingerprint changed mid-probe)",
                account_id,
            )
            return None
        return self.db.update_account(account_id, fields)

    def _stale_fallback_public(self, fallback_row: dict[str, Any]) -> AccountPublic:
        latest = self.db.get_account(fallback_row["id"])
        return self._to_public(latest or fallback_row)

    async def probe_account(
        self,
        account_id: str,
        interactive: bool = False,
        cb_permit: int | None = None,
    ) -> AccountPublic:
        return await self._execute_check(
            account_id, force_wake=False, interactive=interactive, cb_permit=cb_permit
        )

    async def wake_account(
        self,
        account_id: str,
        interactive: bool = True,
        cb_permit: int | None = None,
    ) -> AccountPublic:
        return await self._execute_check(
            account_id, force_wake=True, interactive=interactive, cb_permit=cb_permit
        )

    async def _execute_check(
        self,
        account_id: str,
        force_wake: bool,
        interactive: bool,
        cb_permit: int | None = None,
    ) -> AccountPublic:
        slot_cm = (
            self.limiter.interactive_slot()
            if interactive
            else self.limiter.background_slot()
        )
        async with slot_cm:
            rt = self._runtime(account_id)
            async with rt.lock:
                row = self.db.get_account(account_id)
                if not row:
                    raise AccountNotFoundError(account_id)
                if not row["enabled"] and not force_wake:
                    return self._to_public(row)

                started = time.monotonic()
                now = time.time()
                old_status = row["status"]
                expected_fp = row["cookie_fingerprint"]
                interval = row.get("wake_interval_sec") or self.settings.warden_default_interval_sec
                cookies = self.secret_box.decrypt_str(row["cookies_enc"])

                try:
                    access_token, hatch_token, vm_id, used_cached = await self._resolve_tokens(
                        row, cookies, force_refresh=False, need_hatch=not force_wake
                    )
                    expected_fp = row["cookie_fingerprint"]
                    cookies = row.get("_decrypted_cookies") or cookies
                    assert vm_id is not None

                    if force_wake:
                        access_token = await self._wake_vm_safe(
                            account_id,
                            cookies,
                            vm_id,
                            access_token,
                            used_cached,
                            retry_count=row["waking_attempts"],
                            row=row,
                        )
                        expected_fp = row["cookie_fingerprint"]
                        cookies = row.get("_decrypted_cookies") or cookies
                        if not hatch_token:
                            access_token, hatch_token, vm_id, used_cached = await self._resolve_tokens(
                                row, cookies, force_refresh=False, need_hatch=True
                            )
                            expected_fp = row["cookie_fingerprint"]
                            cookies = row.get("_decrypted_cookies") or cookies
                        assert hatch_token is not None
                        try:
                            probe_res = await self._run_io(
                                self.client.probe_gateway,
                                cookies,
                                vm_id,
                                access_token,
                                hatch_token,
                                row.get("identity_json") is None,
                            )
                        except (VmSleepingError, GatewayTimeoutError, GatewayWakeNeededError):
                            # Wake command was accepted, VM may still be booting -> mark WAKING
                            return await self._handle_sleeping(
                                row,
                                old_status,
                                expected_fp=expected_fp,
                                vm_id=vm_id,
                                cookies=cookies,
                                access_token=access_token,
                                used_cached_access_token=False,
                                already_woke=True,
                                latency_ms=int((time.monotonic() - started) * 1000),
                                cb_permit=cb_permit,
                            )
                    else:
                        assert hatch_token is not None
                        try:
                            probe_res = await self._run_io(
                                self.client.probe_gateway,
                                cookies,
                                vm_id,
                                access_token,
                                hatch_token,
                                row.get("identity_json") is None,
                            )
                        except TransientGatewayError as first_err:
                            # If cached tokens were rejected at WS upgrade, refresh once
                            if "rejected" in str(first_err).lower():
                                self.db.update_account(account_id, {"cached_tokens_enc": None})
                                access_token, hatch_token, vm_id, used_cached = await self._resolve_tokens(
                                    row, cookies, force_refresh=True, need_hatch=True
                                )
                                expected_fp = row["cookie_fingerprint"]
                                cookies = row.get("_decrypted_cookies") or cookies
                                assert hatch_token is not None
                                probe_res = await self._run_io(
                                    self.client.probe_gateway,
                                    cookies,
                                    vm_id,
                                    access_token,
                                    hatch_token,
                                    row.get("identity_json") is None,
                                )
                            elif isinstance(first_err, GatewayWakeNeededError):
                                if self.circuit.state == CircuitState.DEGRADED:
                                    raise first_err
                                return await self._handle_sleeping(
                                    row,
                                    old_status,
                                    expected_fp=expected_fp,
                                    vm_id=vm_id,
                                    cookies=cookies,
                                    access_token=access_token,
                                    used_cached_access_token=used_cached,
                                    already_woke=False,
                                    latency_ms=int((time.monotonic() - started) * 1000),
                                    reason=sanitize_error(str(first_err)),
                                    cb_permit=cb_permit,
                                )
                            elif isinstance(first_err, GatewayTimeoutError):
                                # Confirm via /api/session before deciding between sleep vs outage
                                info = await self._run_io(self.client.fetch_session_info, cookies)
                                session_vm = info.get("vm_id")
                                if session_vm and session_vm != vm_id:
                                    self.db.update_account(
                                        account_id,
                                        {"vm_id": session_vm, "cached_tokens_enc": None},
                                    )
                                raise first_err
                            else:
                                raise

                    # Success -> ALIVE
                    latency_ms = int((time.monotonic() - started) * 1000)
                    fields: dict[str, Any] = {
                        "status": AccountStatus.ALIVE.value,
                        "last_checked_at": now,
                        "last_alive_at": now,
                        "next_check_at": now
                        + apply_jitter(float(interval), self.settings.warden_jitter_ratio),
                        "consecutive_failures": 0,
                        "waking_attempts": 0,
                        "last_error_code": None,
                        "last_error_summary": None,
                    }
                    if force_wake:
                        fields["last_wake_at"] = now
                    if probe_res.get("identity"):
                        fields["identity_json"] = json.dumps(
                            probe_res["identity"], ensure_ascii=False
                        )

                    await self._record_cb_outcome(account_id, False, permit_id=cb_permit)
                    await self.limiter.on_success()

                    alert_state = await self._maybe_alert(
                        row=row,
                        old_status=old_status,
                        new_status=AccountStatus.ALIVE.value,
                        error_code=None,
                        consecutive_failures=0,
                    )
                    fields["alert_state_json"] = json.dumps(alert_state)
                    updated = self._commit_probe_update(account_id, expected_fp, fields)
                    if updated is None:
                        return self._stale_fallback_public(row)
                    self.db.append_event(
                        account_id,
                        event_type="WAKE_OK" if force_wake else "PROBE_OK",
                        old_status=old_status,
                        new_status=AccountStatus.ALIVE.value,
                        latency_ms=latency_ms,
                    )
                    await self._broadcast_account(updated)
                    return self._to_public(updated)

                except CookieExpiredError as exc:
                    expected_fp = row["cookie_fingerprint"]
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_cookie_expired(
                        row, old_status, expected_fp, exc, latency_ms
                    )

                except VmSleepingError as exc:
                    expected_fp = row["cookie_fingerprint"]
                    cookies = row.get("_decrypted_cookies") or cookies
                    latency_ms = int((time.monotonic() - started) * 1000)
                    fresh_row = self.db.get_account(account_id) or row
                    if fresh_row["cookie_fingerprint"] != expected_fp:
                        return self._stale_fallback_public(fresh_row)
                    vm_id = fresh_row.get("vm_id")
                    access_token = None
                    used_cached = False
                    if vm_id:
                        try:
                            cached = self._load_cached_tokens(fresh_row)
                            access_token = cached.get("access_token") if cached else None
                            used_cached = bool(access_token)
                            if not access_token:
                                access_token = await self._run_io(
                                    self.client.fetch_access_token, cookies
                                )
                        except CookieExpiredError as auth_exc:
                            return await self._handle_cookie_expired(
                                fresh_row, old_status, expected_fp, auth_exc, latency_ms
                            )
                        except RateLimitError as rl_exc:
                            return await self._handle_rate_limit(
                                fresh_row, old_status, expected_fp, rl_exc, latency_ms, cb_permit=cb_permit
                            )
                        except TransientGatewayError as tr_exc:
                            return await self._handle_transient_error(
                                fresh_row, old_status, expected_fp, tr_exc, latency_ms, cb_permit=cb_permit
                            )

                    return await self._handle_sleeping(
                        fresh_row,
                        old_status,
                        expected_fp=expected_fp,
                        vm_id=vm_id,
                        cookies=cookies,
                        access_token=access_token,
                        used_cached_access_token=used_cached,
                        already_woke=force_wake,
                        latency_ms=latency_ms,
                        reason=sanitize_error(str(exc)),
                        cb_permit=cb_permit,
                    )

                except RateLimitError as exc:
                    expected_fp = row["cookie_fingerprint"]
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_rate_limit(
                        row, old_status, expected_fp, exc, latency_ms, cb_permit=cb_permit
                    )

                except TransientGatewayError as exc:
                    expected_fp = row["cookie_fingerprint"]
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_transient_error(
                        row, old_status, expected_fp, exc, latency_ms, cb_permit=cb_permit
                    )

                except Exception as exc:
                    expected_fp = row["cookie_fingerprint"]
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_transient_error(
                        row,
                        old_status,
                        expected_fp,
                        TransientGatewayError(sanitize_error(str(exc))),
                        latency_ms,
                        cb_permit=cb_permit,
                    )

    async def _handle_cookie_expired(
        self,
        row: dict[str, Any],
        old_status: str,
        expected_fp: str,
        exc: CookieExpiredError,
        latency_ms: int,
    ) -> AccountPublic:
        now = time.time()
        account_id = row["id"]
        summary = sanitize_error(str(exc))
        failures = int(row["consecutive_failures"]) + 1
        alert_state = await self._maybe_alert(
            row=row,
            old_status=old_status,
            new_status=AccountStatus.COOKIE_EXPIRED.value,
            error_code="COOKIE_EXPIRED",
            consecutive_failures=failures,
        )
        updated = self._commit_probe_update(
            account_id,
            expected_fp,
            {
                "status": AccountStatus.COOKIE_EXPIRED.value,
                "cached_tokens_enc": None,
                "last_checked_at": now,
                "next_check_at": None,
                "consecutive_failures": failures,
                "last_error_code": "COOKIE_EXPIRED",
                "last_error_summary": summary,
                "alert_state_json": json.dumps(alert_state),
            },
        )
        if updated is None:
            return self._stale_fallback_public(row)
        self.db.append_event(
            account_id,
            event_type="COOKIE_EXPIRED",
            old_status=old_status,
            new_status=AccountStatus.COOKIE_EXPIRED.value,
            error_code="COOKIE_EXPIRED",
            detail=summary,
            latency_ms=latency_ms,
        )
        await self._broadcast_account(updated)
        return self._to_public(updated)

    async def _handle_sleeping(
        self,
        row: dict[str, Any],
        old_status: str,
        expected_fp: str,
        vm_id: str | None,
        cookies: str,
        access_token: str | None,
        used_cached_access_token: bool,
        already_woke: bool,
        latency_ms: int,
        reason: str = "VM sleeping",
        cb_permit: int | None = None,
    ) -> AccountPublic:
        now = time.time()
        account_id = row["id"]
        attempts = int(row["waking_attempts"])

        if vm_id and access_token and attempts < self.settings.warden_waking_max_retries:
            if not already_woke:
                try:
                    await self._wake_vm_safe(
                        account_id,
                        cookies,
                        vm_id,
                        access_token,
                        used_cached_access_token,
                        retry_count=attempts,
                    )
                except RateLimitError as rl_exc:
                    return await self._handle_rate_limit(
                        row, old_status, expected_fp, rl_exc, latency_ms, cb_permit=cb_permit
                    )
                except CookieExpiredError as auth_exc:
                    return await self._handle_cookie_expired(
                        row, old_status, expected_fp, auth_exc, latency_ms
                    )
                except TransientGatewayError as tr_exc:
                    return await self._handle_transient_error(
                        row, old_status, expected_fp, tr_exc, latency_ms, cb_permit=cb_permit
                    )

            new_attempts = attempts + 1
            delay = apply_jitter(
                float(self.settings.warden_waking_retry_delay_sec),
                self.settings.warden_jitter_ratio,
            )
            updated = self._commit_probe_update(
                account_id,
                expected_fp,
                {
                    "status": AccountStatus.WAKING.value,
                    "last_checked_at": now,
                    "last_wake_at": now,
                    "next_check_at": now + delay,
                    "waking_attempts": new_attempts,
                    "last_error_code": None,
                    "last_error_summary": f"Wake sent ({new_attempts}/{self.settings.warden_waking_max_retries})",
                },
            )
            if updated is None:
                return self._stale_fallback_public(row)
            self.db.append_event(
                account_id,
                event_type="WAKE_SENT",
                old_status=old_status,
                new_status=AccountStatus.WAKING.value,
                detail=f"attempt={new_attempts}/{self.settings.warden_waking_max_retries}",
                latency_ms=latency_ms,
            )
            await self._broadcast_account(updated)
            return self._to_public(updated)

        if not vm_id:
            # No cached vm_id yet and /api/session reports unavailable -> SLEEPING with backoff
            failures = int(row["consecutive_failures"]) + 1
            delay = full_jitter_backoff(failures, base=30.0, cap=600.0)
            updated = self._commit_probe_update(
                account_id,
                expected_fp,
                {
                    "status": AccountStatus.SLEEPING.value,
                    "last_checked_at": now,
                    "next_check_at": now + delay,
                    "consecutive_failures": failures,
                    "last_error_code": "VM_UNAVAILABLE_NO_ID",
                    "last_error_summary": reason,
                },
            )
            if updated is None:
                return self._stale_fallback_public(row)
            self.db.append_event(
                account_id,
                event_type="VM_SLEEPING",
                old_status=old_status,
                new_status=AccountStatus.SLEEPING.value,
                error_code="VM_UNAVAILABLE_NO_ID",
                detail=reason,
                latency_ms=latency_ms,
            )
            await self._broadcast_account(updated)
            return self._to_public(updated)

        # Waking failed >= max_retries (3): transition to ERROR + alert + 60-minute slow-retry
        await self._record_cb_outcome(account_id, True, permit_id=cb_permit)
        failures = max(2, int(row["consecutive_failures"]) + 1)
        summary = f"VM stayed sleeping after {attempts} wake attempts"
        slow_delay = apply_jitter(
            float(self.settings.warden_error_slow_retry_sec),
            self.settings.warden_jitter_ratio,
        )
        alert_state = await self._maybe_alert(
            row=row,
            old_status=old_status,
            new_status=AccountStatus.ERROR.value,
            error_code="WAKE_FAILED",
            consecutive_failures=failures,
        )
        updated = self._commit_probe_update(
            account_id,
            expected_fp,
            {
                "status": AccountStatus.ERROR.value,
                "last_checked_at": now,
                "next_check_at": now + slow_delay,
                "consecutive_failures": failures,
                "waking_attempts": 0,
                "last_error_code": "WAKE_FAILED",
                "last_error_summary": summary,
                "alert_state_json": json.dumps(alert_state),
            },
        )
        if updated is None:
            return self._stale_fallback_public(row)
        self.db.append_event(
            account_id,
            event_type="WAKE_FAILED",
            old_status=old_status,
            new_status=AccountStatus.ERROR.value,
            error_code="WAKE_FAILED",
            detail=f"{summary}; slow-retry in {int(slow_delay)}s",
            latency_ms=latency_ms,
        )
        await self._broadcast_account(updated)
        return self._to_public(updated)

    async def _handle_rate_limit(
        self,
        row: dict[str, Any],
        old_status: str,
        expected_fp: str,
        exc: RateLimitError,
        latency_ms: int,
        cb_permit: int | None = None,
    ) -> AccountPublic:
        now = time.time()
        account_id = row["id"]
        prev_limit = await self.limiter.on_rate_limit(exc.retry_after_sec)
        if prev_limit != 1:
            logger.warning(
                "HTTP 429 received on %s; dropping background concurrency to 1",
                account_id,
            )
        failures = int(row["consecutive_failures"]) + 1
        delay = full_jitter_backoff(failures, retry_after=exc.retry_after_sec)
        new_status = (
            AccountStatus.ERROR.value if failures >= 3 else old_status
        )
        summary = sanitize_error(str(exc))
        await self._record_cb_outcome(account_id, True, permit_id=cb_permit)
        alert_state = await self._maybe_alert(
            row=row,
            old_status=old_status,
            new_status=new_status,
            error_code="RATE_LIMITED",
            consecutive_failures=failures,
        )
        updated = self._commit_probe_update(
            account_id,
            expected_fp,
            {
                "status": new_status,
                "last_checked_at": now,
                "next_check_at": now + delay,
                "consecutive_failures": failures,
                "last_error_code": "RATE_LIMITED",
                "last_error_summary": summary,
                "alert_state_json": json.dumps(alert_state),
            },
        )
        if updated is None:
            return self._stale_fallback_public(row)
        self.db.append_event(
            account_id,
            event_type="RATE_LIMITED",
            old_status=old_status,
            new_status=new_status,
            error_code="RATE_LIMITED",
            detail=f"backoff={int(delay)}s retry_after={exc.retry_after_sec}",
            latency_ms=latency_ms,
        )
        await self._broadcast_account(updated)
        return self._to_public(updated)

    async def _handle_transient_error(
        self,
        row: dict[str, Any],
        old_status: str,
        expected_fp: str,
        exc: TransientGatewayError,
        latency_ms: int,
        cb_permit: int | None = None,
    ) -> AccountPublic:
        now = time.time()
        account_id = row["id"]
        failures = int(row["consecutive_failures"]) + 1
        delay = full_jitter_backoff(failures)
        new_status = AccountStatus.ERROR.value if failures >= 3 else old_status
        summary = sanitize_error(str(exc))

        await self._record_cb_outcome(account_id, True, permit_id=cb_permit)
        alert_state = await self._maybe_alert(
            row=row,
            old_status=old_status,
            new_status=new_status,
            error_code="TRANSIENT_ERROR",
            consecutive_failures=failures,
        )
        updated = self._commit_probe_update(
            account_id,
            expected_fp,
            {
                "status": new_status,
                "last_checked_at": now,
                "next_check_at": now + delay,
                "consecutive_failures": failures,
                "last_error_code": "TRANSIENT_ERROR",
                "last_error_summary": summary,
                "alert_state_json": json.dumps(alert_state),
            },
        )
        if updated is None:
            return self._stale_fallback_public(row)
        self.db.append_event(
            account_id,
            event_type="TRANSIENT_ERROR",
            old_status=old_status,
            new_status=new_status,
            error_code="TRANSIENT_ERROR",
            detail=summary,
            latency_ms=latency_ms,
        )
        await self._broadcast_account(updated)
        return self._to_public(updated)

    async def _record_cb_outcome(
        self,
        account_id: str,
        is_transient_failure: bool,
        permit_id: int | None = None,
    ) -> None:
        old_s, new_s, failed, total = self.circuit.record_outcome(
            account_id, is_transient_failure, permit_id=permit_id
        )
        if old_s != new_s:
            await self.alerts.notify_circuit_breaker(
                old_s.value, new_s.value, failed, total
            )
            await self.broker.publish("system_updated", self.get_system_status().model_dump())

    async def process_pending_alerts(self, now: float | None = None) -> int:
        """Retry failed webhook deliveries without making any muse.ai requests."""
        if not self.alerts.enabled:
            return 0
        rows = self.db.list_pending_alert_accounts()
        retried = 0
        for row in rows:
            acc_id = row["id"]
            async with self._runtime(acc_id).lock:
                latest = self.db.get_account(acc_id)
                if not latest:
                    continue
                try:
                    alert_state = json.loads(latest.get("alert_state_json") or "{}")
                except Exception:
                    alert_state = {}
                new_state, changed = await self.alerts.retry_pending_alert(
                    account_id=acc_id,
                    account_name=latest["name"],
                    alert_state=alert_state,
                    circuit_degraded=(self.circuit.state == CircuitState.DEGRADED),
                    now=now,
                )
                if changed:
                    self.db.update_account(
                        acc_id, {"alert_state_json": json.dumps(new_state)}
                    )
                    retried += 1
        return retried

    async def _maybe_alert(
        self,
        row: dict[str, Any],
        old_status: str,
        new_status: str,
        error_code: str | None,
        consecutive_failures: int,
    ) -> dict[str, Any]:
        try:
            alert_state = json.loads(row.get("alert_state_json") or "{}")
        except Exception:
            alert_state = {}
        return await self.alerts.notify_account_transition(
            account_id=row["id"],
            account_name=row["name"],
            old_status=old_status,
            new_status=new_status,
            error_code=error_code,
            consecutive_failures=consecutive_failures,
            circuit_degraded=(self.circuit.state == CircuitState.DEGRADED),
            alert_state=alert_state,
        )

    # -- Async Staggered Wake All with Live Progress & Cancel -----------------

    def get_wake_all_status(self) -> WakeAllStatusPublic:
        return self._wake_all_state.model_copy()

    async def start_wake_all(self) -> WakeAllStatusPublic:
        if self._wake_all_task and not self._wake_all_task.done():
            return self.get_wake_all_status()

        candidates = self.db.list_wake_all_candidates()
        self._wake_all_cancel.clear()
        self._wake_all_state = WakeAllStatusPublic(
            running=True,
            cancel_requested=False,
            total=len(candidates),
            completed=0,
            succeeded=0,
            failed=0,
            current_account_id=None,
            started_at=time.time(),
            finished_at=None,
        )
        await self.broker.publish("wake_all_progress", self._wake_all_state.model_dump())
        self._wake_all_task = asyncio.create_task(self._run_wake_all(candidates))
        return self.get_wake_all_status()

    async def cancel_wake_all(self) -> WakeAllStatusPublic:
        if self._wake_all_task and not self._wake_all_task.done():
            self._wake_all_cancel.set()
            self._wake_all_state.cancel_requested = True
            await self.broker.publish("wake_all_progress", self._wake_all_state.model_dump())
        return self.get_wake_all_status()

    async def _run_wake_all(self, candidates: list[dict[str, Any]]) -> None:
        total = len(candidates)
        # Spread 50 accounts smoothly across ~warden_wake_all_target_duration_sec (default 180s),
        # while keeping small batches crisp.
        if total <= 1:
            per_step_delay = 0.0
        else:
            target = self.settings.warden_wake_all_target_duration_sec * min(1.0, total / 50.0)
            per_step_delay = target / max(1, total - 1)

        try:
            for idx, acc in enumerate(candidates):
                if self._wake_all_cancel.is_set():
                    break
                acc_id = acc["id"]
                self._wake_all_state.current_account_id = acc_id
                await self.broker.publish("wake_all_progress", self._wake_all_state.model_dump())
                try:
                    res = await self.wake_account(acc_id, interactive=False)
                    if res.status in (AccountStatus.ALIVE, AccountStatus.WAKING):
                        self._wake_all_state.succeeded += 1
                    else:
                        self._wake_all_state.failed += 1
                except Exception:
                    self._wake_all_state.failed += 1
                self._wake_all_state.completed += 1
                await self.broker.publish("wake_all_progress", self._wake_all_state.model_dump())

                if idx < total - 1 and per_step_delay > 0 and not self._wake_all_cancel.is_set():
                    jittered_wait = max(0.1, per_step_delay * random.uniform(0.7, 1.3))
                    try:
                        await asyncio.wait_for(self._wake_all_cancel.wait(), timeout=jittered_wait)
                        break
                    except asyncio.TimeoutError:
                        pass
        finally:
            self._wake_all_state.running = False
            self._wake_all_state.current_account_id = None
            self._wake_all_state.finished_at = time.time()
            await self.broker.publish("wake_all_progress", self._wake_all_state.model_dump())
            await self.broker.publish("system_updated", self.get_system_status().model_dump())

    # -- Channel-Agnostic Phase 2 Contract ------------------------------------

    async def send_message(
        self,
        account_id: str,
        text: str,
        session_id: str | None = None,
        on_event: Callable[[ChatEvent], Awaitable[None]] | None = None,
        wait_timeout: float = 60.0,
    ) -> ChatReply:
        """Channel-agnostic interface for Phase 2 adapters (auto-wakes, locks per account)."""
        async with self.limiter.interactive_slot():
            rt = self._runtime(account_id)
            async with rt.lock:
                row = self.db.get_account(account_id)
                if not row:
                    raise AccountNotFoundError(account_id)
                if not row["enabled"] or row["status"] == AccountStatus.COOKIE_EXPIRED.value:
                    raise CookieExpiredError(f"Account `{account_id}` is not active ({row['status']}).")

                cookies = self.secret_box.decrypt_str(row["cookies_enc"])
                access_token, hatch_token, vm_id, used_cached = await self._resolve_tokens(
                    row, cookies, force_refresh=False, need_hatch=True
                )
                assert vm_id is not None and hatch_token is not None

                try:
                    result = await self._run_io(
                        self.client.send_chat_sync,
                        cookies,
                        vm_id,
                        row["node_id"],
                        access_token,
                        hatch_token,
                        text,
                        session_id,
                        wait_timeout,
                    )
                except (VmSleepingError, GatewayWakeNeededError, GatewayTimeoutError):
                    # Auto-wake once and probe progressively (3s -> 4s -> 6s -> 10s -> 15s -> 22s, 60s total)
                    # matching measured ~3.7s real VM wake while still covering slow boots up to 60s.
                    await self._wake_vm_safe(
                        account_id, cookies, vm_id, access_token, used_cached, retry_count=0
                    )
                    wait_steps = (3.0, 4.0, 6.0, 10.0, 15.0, 22.0)
                    for wake_round, wait_step in enumerate(wait_steps):
                        await asyncio.sleep(wait_step)
                        access_token, hatch_token, vm_id, _ = await self._resolve_tokens(
                            row, cookies, force_refresh=(wake_round == 0), need_hatch=True
                        )
                        assert vm_id is not None and hatch_token is not None
                        try:
                            result = await self._run_io(
                                self.client.send_chat_sync,
                                cookies,
                                vm_id,
                                row["node_id"],
                                access_token,
                                hatch_token,
                                text,
                                session_id,
                                wait_timeout,
                            )
                            break
                        except (VmSleepingError, GatewayWakeNeededError, GatewayTimeoutError):
                            if wake_round == len(wait_steps) - 1:
                                raise

                reply = ChatReply(
                    account_id=account_id,
                    session_id=session_id,
                    seq=result.get("seq"),
                    text=result.get("text", ""),
                    resources=result.get("resources", []),
                    raw=result.get("raw"),
                )
                if on_event is not None:
                    await on_event(
                        ChatEvent(
                            kind="reply",
                            seq=reply.seq,
                            text=reply.text,
                            raw=reply.raw or {},
                        )
                    )
                return reply

    async def list_sessions(self, account_id: str) -> list[dict[str, Any]]:
        async with self.limiter.interactive_slot():
            rt = self._runtime(account_id)
            async with rt.lock:
                row = self.db.get_account(account_id)
                if not row:
                    raise AccountNotFoundError(account_id)
                cookies = self.secret_box.decrypt_str(row["cookies_enc"])
                access_token, hatch_token, vm_id, _ = await self._resolve_tokens(
                    row, cookies, force_refresh=False, need_hatch=True
                )
                assert vm_id is not None and hatch_token is not None
                return await self._run_io(
                    self.client.list_sessions_sync,
                    cookies,
                    vm_id,
                    access_token,
                    hatch_token,
                )

    # -- Ephemeral Test Chat --------------------------------------------------

    def _clear_test_chat_ram(self, chat_id: str) -> None:
        self._test_chat_prompts.pop(chat_id, None)
        self._test_chat_first_sent.discard(chat_id)
        self._test_chat_media.pop(chat_id, None)

    async def _remove_missing_test_chat(self, chat_id: str) -> None:
        removed = self.db.delete_test_chat_session(chat_id)
        self._clear_test_chat_ram(chat_id)
        if removed:
            await self.broker.publish("system_updated", self.get_system_status().model_dump())

    async def _run_shielded_test_chat(self, coro: Awaitable[Any]) -> Any:
        task: asyncio.Task[Any] = asyncio.create_task(coro)
        self._active_test_chat_tasks.add(task)
        task.add_done_callback(self._active_test_chat_tasks.discard)
        return await asyncio.shield(task)

    def startup_recover_test_chats(self) -> dict[str, int]:
        return self.db.recover_test_chat_sessions_on_startup(time.time())

    def startup_recover_test_calls(self) -> dict[str, int]:
        return self.db.recover_test_voice_calls_on_startup(time.time())

    def _nudge_account_on_confirmed_cookie_expiry(self, account_id: str) -> None:
        latest = self.db.get_account(account_id)
        if not latest:
            return
        fields: dict[str, Any] = {"cached_tokens_enc": None}
        if (
            latest["enabled"]
            and latest["status"] != AccountStatus.COOKIE_EXPIRED.value
        ):
            fields["next_check_at"] = time.time()
        self.db.update_account(account_id, fields)

    async def _execute_with_bounded_wake(
        self,
        *,
        account_id: str,
        row: dict[str, Any],
        cookies: str,
        vm_id: str,
        deadline: float,
        wake_cap_sec: float,
        allow_wake: bool,
        op_cap_sec: float,
        op_fn: Callable[[str, str, float], Awaitable[Any]],
    ) -> tuple[Any, bool, int | None]:
        """Run an upstream Muse call with typed upgrade-auth retry and bounded auto-wake."""

        def _budget(cap: float) -> float:
            rem = deadline - time.monotonic()
            if rem <= 0.5:
                raise GatewayTimeoutError("Test chat operation budget exhausted")
            return min(cap, rem)

        current_row = row
        access_token, hatch_token, resolved_vm, used_cached = await self._resolve_tokens(
            current_row,
            cookies,
            force_refresh=False,
            need_hatch=True,
            target_vm_id=vm_id,
            timeout=_budget(10.0),
        )
        assert resolved_vm is not None and hatch_token is not None
        current_row = self.db.get_account(account_id) or current_row

        try:
            try:
                res = await op_fn(access_token, hatch_token, _budget(op_cap_sec))
                return res, False, None
            except GatewayUpgradeAuthError:
                self.db.update_account(account_id, {"cached_tokens_enc": None})
                access_token, hatch_token, _, used_cached = await self._resolve_tokens(
                    current_row,
                    cookies,
                    force_refresh=True,
                    need_hatch=True,
                    target_vm_id=vm_id,
                    timeout=_budget(10.0),
                )
                assert hatch_token is not None
                current_row = self.db.get_account(account_id) or current_row
                res = await op_fn(access_token, hatch_token, _budget(op_cap_sec))
                return res, False, None
        except (VmSleepingError, GatewayWakeNeededError):
            if not allow_wake:
                raise

        # Bounded progressive auto-wake inside the same monotonic deadline
        wake_start = time.monotonic()
        wake_deadline = min(deadline, wake_start + wake_cap_sec)
        if wake_deadline - time.monotonic() < 1.0:
            raise GatewayWakeNeededError("Not enough remaining budget to wake VM")

        access_token = await self._wake_vm_safe(
            account_id,
            cookies,
            vm_id,
            access_token,
            used_cached,
            retry_count=0,
            timeout=_budget(10.0),
        )
        current_row = self.db.get_account(account_id) or current_row
        wake_steps = (3.0, 4.0, 6.0, 7.0)
        refreshed_in_wake = False
        for wake_round, step in enumerate(wake_steps):
            rem_wake = wake_deadline - time.monotonic()
            if rem_wake <= 0.2:
                break
            await asyncio.sleep(min(step, rem_wake))
            current_row = self.db.get_account(account_id) or current_row
            access_token, hatch_token, _, _ = await self._resolve_tokens(
                current_row,
                cookies,
                force_refresh=False,
                need_hatch=True,
                target_vm_id=vm_id,
                timeout=_budget(10.0),
            )
            assert hatch_token is not None
            current_row = self.db.get_account(account_id) or current_row
            try:
                res = await op_fn(access_token, hatch_token, _budget(op_cap_sec))
                wake_ms = int((time.monotonic() - wake_start) * 1000)
                return res, True, wake_ms
            except GatewayUpgradeAuthError:
                if refreshed_in_wake:
                    raise
                refreshed_in_wake = True
                self.db.update_account(account_id, {"cached_tokens_enc": None})
                access_token, hatch_token, _, _ = await self._resolve_tokens(
                    current_row,
                    cookies,
                    force_refresh=True,
                    need_hatch=True,
                    target_vm_id=vm_id,
                    timeout=_budget(10.0),
                )
                assert hatch_token is not None
                current_row = self.db.get_account(account_id) or current_row
                try:
                    res = await op_fn(access_token, hatch_token, _budget(op_cap_sec))
                    wake_ms = int((time.monotonic() - wake_start) * 1000)
                    return res, True, wake_ms
                except (VmSleepingError, GatewayWakeNeededError):
                    if wake_round == len(wake_steps) - 1 or time.monotonic() >= wake_deadline:
                        raise
            except (VmSleepingError, GatewayWakeNeededError):
                if wake_round == len(wake_steps) - 1 or time.monotonic() >= wake_deadline:
                    raise
        raise GatewayWakeNeededError("VM stayed sleeping within Test Chat wake budget")

    async def create_test_chat(self, account_id: str) -> TestChatCreateResponse:
        row = self.db.get_account(account_id)
        if not row:
            raise AccountNotFoundError(account_id)
        if not row["enabled"] or row["status"] != AccountStatus.ALIVE.value:
            raise TestChatInvalidStateError(
                f"Account `{account_id}` must be ALIVE to start Test Chat (current: {row['status']})."
            )
        vm_id = (row.get("vm_id") or "").strip()
        if not vm_id:
            raise TestChatInvalidStateError(f"Account `{account_id}` has no VM ID yet.")

        now = time.time()
        expires_at = now + self.settings.warden_test_chat_idle_ttl_sec
        chat_id = f"tc-{secrets.token_hex(12)}"
        created = self.db.create_test_chat_session(
            {
                "chat_id": chat_id,
                "account_id": account_id,
                "vm_id": vm_id,
                "muse_session_id": None,
                "state": TestChatState.NEW.value,
                "last_activity_at": now,
                "expires_at": expires_at,
                "created_at": now,
            }
        )
        return TestChatCreateResponse(
            chat_id=created["chat_id"],
            account_id=created["account_id"],
            vm_id=created["vm_id"],
            state=TestChatState(created["state"]),
            expires_at=created["expires_at"],
        )

    async def send_test_chat_message(
        self,
        chat_id: str,
        text: str,
        instructions: str | None = None,
    ) -> TestChatSendResponse:
        return await self._run_shielded_test_chat(
            self._send_test_chat_message_impl(chat_id, text, instructions)
        )

    async def _send_test_chat_message_impl(
        self,
        chat_id: str,
        text: str,
        instructions: str | None = None,
    ) -> TestChatSendResponse:
        pre = self.db.get_test_chat_session(chat_id)
        if not pre:
            raise TestChatNotFoundError(chat_id)
        account_id = pre["account_id"]

        async with self.limiter.interactive_slot():
            async with self._runtime(account_id).lock:
                sess = self.db.get_test_chat_session(chat_id)
                if not sess:
                    raise TestChatNotFoundError(chat_id)
                if sess["state"] not in (TestChatState.NEW.value, TestChatState.ACTIVE.value):
                    raise TestChatClosedError("Test chat is closing or unavailable.")

                now = time.time()
                if sess["expires_at"] <= now:
                    if sess["state"] == TestChatState.NEW.value:
                        self.db.delete_test_chat_session(
                            chat_id, expected_states=(TestChatState.NEW.value,)
                        )
                    else:
                        self.db.update_test_chat_session(
                            chat_id,
                            {"state": TestChatState.CLOSING.value, "next_cleanup_at": now},
                            expected_states=(TestChatState.ACTIVE.value,),
                        )
                        await self.broker.publish(
                            "system_updated", self.get_system_status().model_dump()
                        )
                    self._clear_test_chat_ram(chat_id)
                    raise TestChatClosedError("Test chat session expired.")

                acc = self.db.get_account(account_id)
                if not acc:
                    raise AccountNotFoundError(account_id)
                if not acc["enabled"] or acc["status"] != AccountStatus.ALIVE.value:
                    raise TestChatInvalidStateError(
                        f"Account `{account_id}` is no longer ALIVE ({acc['status']})."
                    )

                vm_id = sess["vm_id"]
                cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
                deadline = time.monotonic() + self.settings.warden_test_chat_send_budget_sec
                woke_vm = False
                wake_ms: int | None = None

                # Lazy remote side-chat creation on first send
                if sess["state"] == TestChatState.NEW.value:
                    cas = self.db.update_test_chat_session(
                        chat_id,
                        {"state": TestChatState.STARTING.value},
                        expected_states=(TestChatState.NEW.value,),
                    )
                    if cas is None:
                        raise TestChatInvalidStateError("Test chat state changed concurrently.")

                    try:
                        sid, woke_vm, wake_ms = await self._execute_with_bounded_wake(
                            account_id=account_id,
                            row=acc,
                            cookies=cookies,
                            vm_id=vm_id,
                            deadline=deadline,
                            wake_cap_sec=20.0,
                            allow_wake=True,
                            op_cap_sec=15.0,
                            op_fn=lambda at, ht, to: self._run_io(
                                self.client.start_test_session_sync,
                                cookies,
                                vm_id,
                                at,
                                ht,
                                "[warden-test]",
                                to,
                                lambda created_sid: self.db.update_test_chat_session(
                                    chat_id, {"muse_session_id": created_sid}
                                ),
                            ),
                        )
                    except SessionStartUnknownError:
                        latest = self.db.get_test_chat_session(chat_id)
                        if latest and latest.get("muse_session_id") is None:
                            self.db.update_test_chat_session(
                                chat_id,
                                {
                                    "state": TestChatState.START_UNKNOWN.value,
                                    "last_error_code": "START_UNKNOWN",
                                    "next_cleanup_at": None,
                                },
                            )
                            await self.broker.publish(
                                "system_updated", self.get_system_status().model_dump()
                            )
                        raise
                    except CookieExpiredError:
                        self._nudge_account_on_confirmed_cookie_expiry(account_id)
                        latest = self.db.get_test_chat_session(chat_id)
                        if latest and latest["state"] == TestChatState.CLOSING_STARTING.value:
                            self.db.delete_test_chat_session(chat_id)
                            await self.broker.publish(
                                "system_updated", self.get_system_status().model_dump()
                            )
                        elif latest and latest["state"] == TestChatState.STARTING.value:
                            self.db.update_test_chat_session(
                                chat_id,
                                {"state": TestChatState.NEW.value},
                                expected_states=(TestChatState.STARTING.value,),
                            )
                        raise
                    except RateLimitError as rl_exc:
                        await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                        latest = self.db.get_test_chat_session(chat_id)
                        if latest and latest["state"] == TestChatState.CLOSING_STARTING.value:
                            self.db.delete_test_chat_session(chat_id)
                            await self.broker.publish(
                                "system_updated", self.get_system_status().model_dump()
                            )
                        elif latest and latest["state"] == TestChatState.STARTING.value:
                            self.db.update_test_chat_session(
                                chat_id,
                                {"state": TestChatState.NEW.value},
                                expected_states=(TestChatState.STARTING.value,),
                            )
                        raise
                    except Exception:
                        latest = self.db.get_test_chat_session(chat_id)
                        if latest and latest["state"] == TestChatState.CLOSING_STARTING.value:
                            self.db.delete_test_chat_session(chat_id)
                            await self.broker.publish(
                                "system_updated", self.get_system_status().model_dump()
                            )
                        elif latest and latest["state"] == TestChatState.STARTING.value:
                            self.db.update_test_chat_session(
                                chat_id,
                                {"state": TestChatState.NEW.value},
                                expected_states=(TestChatState.STARTING.value,),
                            )
                        raise

                    # Persist returned muse_session_id immediately before anything else
                    self.db.update_test_chat_session(chat_id, {"muse_session_id": sid})
                    latest = self.db.get_test_chat_session(chat_id)
                    if latest and latest["state"] == TestChatState.CLOSING_STARTING.value:
                        self.db.update_test_chat_session(
                            chat_id,
                            {"state": TestChatState.CLOSING.value, "next_cleanup_at": time.time()},
                        )
                        await self._attempt_remote_delete_locked(
                            chat_id,
                            acc,
                            target_vm_id=vm_id,
                            muse_session_id=sid,
                            allow_wake=False,
                        )
                        await self.broker.publish(
                            "system_updated", self.get_system_status().model_dump()
                        )
                        raise TestChatClosedError("Test chat was closed.")

                    sess = self.db.update_test_chat_session(
                        chat_id,
                        {"state": TestChatState.ACTIVE.value},
                        expected_states=(TestChatState.STARTING.value,),
                    )
                    if sess is None:
                        raise TestChatClosedError("Test chat closed during start.")

                muse_session_id = (sess.get("muse_session_id") or "").strip()
                if not muse_session_id:
                    raise TestChatInvalidStateError("Missing remote Muse session_id.")

                # Optional volatile System Prompt wrapper ONLY on first send
                outbound_text = text
                if chat_id not in self._test_chat_first_sent:
                    instr = (instructions or "").strip()
                    if instr:
                        wrapped = f"[Session Instructions]\n{instr}\n[/Session Instructions]\n\n{text}"
                        self._test_chat_prompts[chat_id] = _VolatilePromptState(
                            original_text=text,
                            wrapped_text=wrapped,
                        )
                        outbound_text = wrapped

                try:
                    _, send_woke, send_wake_ms = await self._execute_with_bounded_wake(
                        account_id=account_id,
                        row=acc,
                        cookies=cookies,
                        vm_id=vm_id,
                        deadline=deadline,
                        wake_cap_sec=20.0,
                        allow_wake=not woke_vm,
                        op_cap_sec=25.0,
                        op_fn=lambda at, ht, to: self._run_io(
                            self.client.send_test_message_sync,
                            cookies,
                            vm_id,
                            acc["node_id"],
                            at,
                            ht,
                            muse_session_id,
                            outbound_text,
                            to,
                        ),
                    )
                    if send_woke:
                        woke_vm = True
                        wake_ms = send_wake_ms
                except SendDeliveryUnknownError:
                    self._test_chat_first_sent.add(chat_id)
                    done_now = time.time()
                    new_exp = done_now + self.settings.warden_test_chat_idle_ttl_sec
                    self.db.update_test_chat_session(
                        chat_id,
                        {"last_activity_at": done_now, "expires_at": new_exp},
                    )
                    return TestChatSendResponse(
                        chat_id=chat_id,
                        muse_session_id=muse_session_id,
                        status="delivery_unknown",
                        woke_vm=woke_vm,
                        wake_ms=wake_ms,
                        instructions_applied=(chat_id in self._test_chat_prompts),
                        expires_at=new_exp,
                        detail="Send outcome unknown; refresh history before retrying.",
                    )
                except SessionNotFoundError as exc:
                    await self._remove_missing_test_chat(chat_id)
                    raise TestChatNotFoundError(str(exc)) from exc
                except CookieExpiredError:
                    self._nudge_account_on_confirmed_cookie_expiry(account_id)
                    raise
                except RateLimitError as rl_exc:
                    await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                    raise

                self._test_chat_first_sent.add(chat_id)
                done_now = time.time()
                new_exp = done_now + self.settings.warden_test_chat_idle_ttl_sec
                self.db.update_test_chat_session(
                    chat_id,
                    {"last_activity_at": done_now, "expires_at": new_exp},
                )
                return TestChatSendResponse(
                    chat_id=chat_id,
                    muse_session_id=muse_session_id,
                    status="sent",
                    woke_vm=woke_vm,
                    wake_ms=wake_ms,
                    instructions_applied=(chat_id in self._test_chat_prompts),
                    expires_at=new_exp,
                )

    def _register_test_chat_media(
        self, chat_id: str, raw_file: dict[str, Any]
    ) -> TestChatMediaPublic | None:
        path = str(raw_file.get("path") or "").strip()
        if not path or (not path.startswith("sandbox://") and "/media/raw/" not in path):
            return None
        media_id = hashlib.sha256(f"{chat_id}\0{path}".encode("utf-8")).hexdigest()[:16]
        mime_raw = raw_file.get("mime")
        mime = (
            str(mime_raw).strip()[:120]
            if isinstance(mime_raw, str) and mime_raw.strip()
            else mimetypes.guess_type(path.split("?", 1)[0])[0]
        )
        kind = classify_media_kind(raw_file.get("kind"), mime, path)
        fallback_name = os.path.basename(path.split("?", 1)[0]) or kind
        label = str(raw_file.get("label") or fallback_name).strip()[:160]
        bl_raw = raw_file.get("byte_len")
        byte_len = int(bl_raw) if isinstance(bl_raw, (int, float)) and bl_raw >= 0 else None

        bucket = self._test_chat_media.setdefault(chat_id, {})
        if media_id not in bucket and len(bucket) >= 64:
            oldest_key = next(iter(bucket))
            bucket.pop(oldest_key, None)
        bucket[media_id] = _VolatileMediaRef(
            path=path, kind=kind, mime=mime, label=label, byte_len=byte_len
        )
        return TestChatMediaPublic(
            media_id=media_id,
            kind=kind,  # type: ignore[arg-type]
            label=label,
            mime=mime,
            byte_len=byte_len,
            url=f"/api/test-chat/{chat_id}/media/{media_id}",
        )

    def _project_test_chat_messages(
        self,
        chat_id: str,
        raw_events: list[dict[str, Any]],
        prompt_state: _VolatilePromptState | None,
    ) -> list[TestChatMessagePublic]:
        raw_by_seq: dict[int, dict[str, Any]] = {}
        for ev in raw_events:
            seq = ev.get("seq")
            if isinstance(seq, int):
                raw_by_seq[seq] = ev

        projected = muse_to_messages(raw_events)
        out: list[TestChatMessagePublic] = []
        for m in projected:
            role = m.get("role")
            if role not in ("user", "assistant"):
                continue
            seq = m.get("seq")
            text = m.get("text") or ""
            badges: list[str] = []
            media_items: list[TestChatMediaPublic] = []
            seen_media: set[str] = set()
            card_items: list[TestChatLinkCardPublic] = []
            for f in m.get("files") or []:
                registered = self._register_test_chat_media(chat_id, f)
                if registered is not None:
                    if registered.media_id not in seen_media:
                        seen_media.add(registered.media_id)
                        media_items.append(registered)
                else:
                    kind = str(f.get("kind") or "file").capitalize()
                    label = str(f.get("label") or os.path.basename(str(f.get("path") or "")) or "artifact")
                    badges.append(f"{kind} generated · preview unavailable in Test Chat ({label})")
            card = m.get("card")
            if isinstance(card, dict) and card.get("title"):
                safe_url = sanitize_external_url(card.get("url"))
                subtitle_raw = card.get("subtitle")
                status_raw = card.get("status")
                card_items.append(
                    TestChatLinkCardPublic(
                        title=str(card["title"]).strip()[:240],
                        subtitle=(str(subtitle_raw).strip()[:240] if subtitle_raw else None),
                        url=safe_url,
                        status=(str(status_raw).strip()[:60] if status_raw else None),
                        media_kind=detect_public_media_kind(safe_url),  # type: ignore[arg-type]
                    )
                )

            if prompt_state is not None and role == "user":
                matched = False
                if prompt_state.bound_seq is not None:
                    matched = seq == prompt_state.bound_seq
                else:
                    ev = raw_by_seq.get(seq) if isinstance(seq, int) else None
                    payload = (ev.get("payload") or {}) if isinstance(ev, dict) else {}
                    raw_text = str(
                        payload.get("display_text") or payload.get("content") or ""
                    ).strip()
                    if raw_text == prompt_state.wrapped_text.strip():
                        prompt_state.bound_seq = seq
                        prompt_state.bound_message_id = m.get("id")
                        matched = True
                if matched:
                    text = prompt_state.original_text

            if not text and not media_items and not card_items and not badges:
                continue

            ev_for_react = raw_by_seq.get(seq) if isinstance(seq, int) else None
            react_payload = (
                (ev_for_react.get("payload") or {})
                if isinstance(ev_for_react, dict)
                else {}
            )
            reactions = (
                normalize_reaction_emojis(
                    [
                        ev_for_react.get("reaction_emoji"),
                        ev_for_react.get("reactions"),
                        react_payload.get("reaction_emoji"),
                        react_payload.get("reactions"),
                    ]
                )
                if isinstance(ev_for_react, dict)
                else []
            )

            out.append(
                TestChatMessagePublic(
                    seq=seq,
                    id=m.get("id"),
                    role=role,
                    text=text,
                    at_ms=m.get("at_ms"),
                    final=bool(m.get("final", True)),
                    media_badges=badges,
                    media=media_items,
                    cards=card_items,
                    reactions=reactions,
                )
            )
        return out

    async def get_test_chat_history(
        self, chat_id: str, limit: int = 40
    ) -> TestChatHistoryResponse:
        pre = self.db.get_test_chat_session(chat_id)
        if not pre:
            raise TestChatNotFoundError(chat_id)
        if pre["state"] == TestChatState.START_UNKNOWN.value:
            raise TestChatInvalidStateError("Chat creation is unconfirmed. Use End & Delete for cleanup status.")
        if pre["state"] in (TestChatState.CLOSING.value, TestChatState.CLOSING_STARTING.value):
            raise TestChatClosedError("Test chat is closing or unavailable.")
        if pre["expires_at"] <= time.time():
            raise TestChatClosedError("Test chat session expired.")

        account_id = pre["account_id"]
        acc_pre = self.db.get_account(account_id)
        if not acc_pre:
            raise AccountNotFoundError(account_id)

        if pre["state"] == TestChatState.NEW.value or not pre.get("muse_session_id"):
            return TestChatHistoryResponse(
                chat_id=chat_id,
                account_id=account_id,
                account_status=AccountStatus(acc_pre["status"]),
                state=TestChatState(pre["state"]),
                muse_session_id=pre.get("muse_session_id"),
                instructions_applied=(chat_id in self._test_chat_prompts),
                pending_cleanup=False,
                expires_at=pre["expires_at"],
                messages=[],
            )

        async with self.limiter.interactive_slot():
            async with self._runtime(account_id).lock:
                sess = self.db.get_test_chat_session(chat_id)
                if not sess:
                    raise TestChatNotFoundError(chat_id)
                if sess["state"] != TestChatState.ACTIVE.value:
                    raise TestChatClosedError("Test chat is closing or unavailable.")
                if sess["expires_at"] <= time.time():
                    raise TestChatClosedError("Test chat session expired.")
                acc = self.db.get_account(account_id)
                if not acc:
                    raise AccountNotFoundError(account_id)
                muse_session_id = (sess.get("muse_session_id") or "").strip()
                if not muse_session_id:
                    raise TestChatInvalidStateError("Missing remote Muse session_id.")

                cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
                vm_id = sess["vm_id"]
                deadline = time.monotonic() + min(25.0, self.settings.warden_gateway_timeout_sec + 5.0)
                if hasattr(self.client, "fetch_test_history_with_approvals_sync"):
                    history_fn = lambda at, ht, to: self._run_io(
                        self.client.fetch_test_history_with_approvals_sync,
                        cookies,
                        vm_id,
                        at,
                        ht,
                        muse_session_id,
                        limit,
                        to,
                    )
                else:
                    history_fn = lambda at, ht, to: self._run_io(
                        lambda c, v, a, h, s, lim, timeout: (
                            self.client.fetch_test_history_sync(c, v, a, h, s, lim, timeout),
                            None,
                        ),
                        cookies,
                        vm_id,
                        at,
                        ht,
                        muse_session_id,
                        limit,
                        to,
                    )
                try:
                    hist_tuple, _, _ = await self._execute_with_bounded_wake(
                        account_id=account_id,
                        row=acc,
                        cookies=cookies,
                        vm_id=vm_id,
                        deadline=deadline,
                        wake_cap_sec=0.0,
                        allow_wake=False,
                        op_cap_sec=self.settings.warden_gateway_timeout_sec,
                        op_fn=history_fn,
                    )
                except SessionNotFoundError as exc:
                    await self._remove_missing_test_chat(chat_id)
                    raise TestChatNotFoundError(str(exc)) from exc
                except CookieExpiredError:
                    self._nudge_account_on_confirmed_cookie_expiry(account_id)
                    raise
                except RateLimitError as rl_exc:
                    await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                    raise

                raw_events, raw_approvals = hist_tuple
                # Recheck state & expiry after upstream fetch before exposing transcript
                post_sess = self.db.get_test_chat_session(chat_id)
                if not post_sess:
                    raise TestChatNotFoundError(chat_id)
                if post_sess["state"] != TestChatState.ACTIVE.value or post_sess["expires_at"] <= time.time():
                    raise TestChatClosedError("Test chat closed or expired.")

                msgs = self._project_test_chat_messages(
                    chat_id, raw_events, self._test_chat_prompts.get(chat_id)
                )
                approvals = [
                    TestChatApprovalPublic(**a) for a in (raw_approvals or [])
                ]
                return TestChatHistoryResponse(
                    chat_id=chat_id,
                    account_id=account_id,
                    account_status=AccountStatus(acc["status"]),
                    state=TestChatState(post_sess["state"]),
                    muse_session_id=muse_session_id,
                    instructions_applied=(chat_id in self._test_chat_prompts),
                    pending_cleanup=False,
                    expires_at=post_sess["expires_at"],
                    messages=msgs,
                    pending_approvals=approvals,
                    approvals_available=raw_approvals is not None,
                )

    async def decide_test_chat_approval(
        self,
        chat_id: str,
        approval_id: str,
        decision: str,
    ) -> TestChatApprovalDecideResponse:
        return await self._run_shielded_test_chat(
            self._decide_test_chat_approval_impl(chat_id, approval_id, decision)
        )

    async def _decide_test_chat_approval_impl(
        self,
        chat_id: str,
        approval_id: str,
        decision: str,
    ) -> TestChatApprovalDecideResponse:
        pre = self.db.get_test_chat_session(chat_id)
        if not pre:
            raise TestChatNotFoundError(chat_id)
        account_id = pre["account_id"]

        async with self.limiter.interactive_slot():
            async with self._runtime(account_id).lock:
                sess = self.db.get_test_chat_session(chat_id)
                if not sess:
                    raise TestChatNotFoundError(chat_id)
                if sess["state"] != TestChatState.ACTIVE.value:
                    raise TestChatClosedError("Test chat is not active.")
                now = time.time()
                if sess["expires_at"] <= now:
                    raise TestChatClosedError("Test chat session expired.")
                muse_session_id = (sess.get("muse_session_id") or "").strip()
                if not muse_session_id:
                    raise TestChatInvalidStateError("Missing remote Muse session_id.")

                acc = self.db.get_account(account_id)
                if not acc:
                    raise AccountNotFoundError(account_id)
                if not acc["enabled"] or acc["status"] != AccountStatus.ALIVE.value:
                    raise TestChatInvalidStateError(
                        f"Account `{account_id}` is no longer ALIVE ({acc['status']})."
                    )

                vm_id = sess["vm_id"]
                cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
                deadline = time.monotonic() + 20.0
                try:
                    await self._execute_with_bounded_wake(
                        account_id=account_id,
                        row=acc,
                        cookies=cookies,
                        vm_id=vm_id,
                        deadline=deadline,
                        wake_cap_sec=0.0,
                        allow_wake=False,
                        op_cap_sec=15.0,
                        op_fn=lambda at, ht, to: self._run_io(
                            self.client.decide_test_approval_sync,
                            cookies,
                            vm_id,
                            at,
                            ht,
                            muse_session_id,
                            approval_id,
                            decision,
                            to,
                        ),
                    )
                except CookieExpiredError:
                    self._nudge_account_on_confirmed_cookie_expiry(account_id)
                    raise
                except RateLimitError as rl_exc:
                    await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                    raise

                done_now = time.time()
                new_exp = done_now + self.settings.warden_test_chat_idle_ttl_sec
                self.db.update_test_chat_session(
                    chat_id,
                    {"last_activity_at": done_now, "expires_at": new_exp},
                )
                return TestChatApprovalDecideResponse(
                    chat_id=chat_id,
                    approval_id=approval_id,
                    decision="allow_once" if decision == "allow_once" else "deny",
                    ok=True,
                    expires_at=new_exp,
                )

    async def prepare_test_chat_stream(self, chat_id: str) -> dict[str, str]:
        """Validate session state and return credentials without holding AccountRuntime.lock."""
        sess = self.db.get_test_chat_session(chat_id)
        if not sess:
            raise TestChatNotFoundError(chat_id)
        if sess["state"] != TestChatState.ACTIVE.value:
            raise TestChatInvalidStateError("Test chat is not active.")
        if sess["expires_at"] <= time.time():
            raise TestChatInvalidStateError("Test chat session expired.")
        muse_session_id = (sess.get("muse_session_id") or "").strip()
        if not muse_session_id:
            raise TestChatInvalidStateError("Missing remote Muse session_id.")

        account_id = sess["account_id"]
        acc = self.db.get_account(account_id)
        if not acc:
            raise AccountNotFoundError(account_id)
        if not acc["enabled"] or acc["status"] != AccountStatus.ALIVE.value:
            raise TestChatInvalidStateError(
                f"Account `{account_id}` is no longer ALIVE ({acc['status']})."
            )

        vm_id = sess["vm_id"]
        cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
        cached = self._load_cached_tokens(acc)
        if (
            cached
            and cached.get("vm_id") == vm_id
            and cached.get("access_token")
            and cached.get("hatch_token")
        ):
            access_token = str(cached["access_token"])
            hatch_token = str(cached["hatch_token"])
        else:
            async with self.limiter.interactive_slot():
                async with self._runtime(account_id).lock:
                    fresh_acc = self.db.get_account(account_id)
                    if not fresh_acc:
                        raise AccountNotFoundError(account_id)
                    access_token, hatch_token, _, _ = await self._resolve_tokens(
                        fresh_acc,
                        cookies,
                        force_refresh=False,
                        need_hatch=True,
                        target_vm_id=vm_id,
                        timeout=10.0,
                    )
        assert hatch_token is not None
        return {
            "chat_id": chat_id,
            "account_id": account_id,
            "vm_id": vm_id,
            "muse_session_id": muse_session_id,
            "cookies": cookies,
            "access_token": access_token,
            "hatch_token": hatch_token,
        }

    async def stream_test_chat_events(
        self,
        stream_ctx: dict[str, str],
        *,
        after_seq: int = 0,
        is_disconnected: Callable[[], Awaitable[bool]] | None = None,
    ) -> AsyncIterator[str]:
        """Bridge a lock-free dedicated WS stream to SSE frames without blocking keep-alive."""
        chat_id = stream_ctx["chat_id"]
        account_id = stream_ctx["account_id"]
        vm_id = stream_ctx["vm_id"]
        muse_session_id = stream_ctx["muse_session_id"]
        cookies = stream_ctx["cookies"]
        access_token = stream_ctx["access_token"]
        hatch_token = stream_ctx["hatch_token"]

        existing = self._test_chat_streams.pop(chat_id, None)
        if existing is not None:
            existing.set()
        if len(self._test_chat_streams) >= self._max_test_chat_streams:
            yield 'event: stream_error\ndata: {"reason":"busy"}\n\n'
            return

        stop_event = threading.Event()
        self._test_chat_streams[chat_id] = stop_event
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[tuple[str, dict[str, Any]] | None] = asyncio.Queue(maxsize=256)
        missing_session_cleanup: asyncio.Task[None] | None = None

        async def _cleanup_missing_session() -> None:
            async with self._runtime(account_id).lock:
                await self._remove_missing_test_chat(chat_id)

        def _mark_session_missing() -> None:
            nonlocal missing_session_cleanup
            # Finish cleanup even if the SSE client disconnects before consuming the error.
            missing_session_cleanup = asyncio.create_task(_cleanup_missing_session())
            self._active_test_chat_tasks.add(missing_session_cleanup)
            missing_session_cleanup.add_done_callback(self._active_test_chat_tasks.discard)

        def _enqueue(item: tuple[str, dict[str, Any]] | None) -> None:
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                if item is not None:
                    return
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass

        def _push(name: str, payload: dict[str, Any]) -> None:
            if stop_event.is_set():
                return
            try:
                loop.call_soon_threadsafe(_enqueue, (name, payload))
            except RuntimeError:
                pass

        def _worker() -> None:
            try:
                self.client.stream_test_events_sync(
                    cookies,
                    vm_id,
                    access_token,
                    hatch_token,
                    muse_session_id,
                    stop_event,
                    _push,
                    after_chat_event_seq=after_seq,
                    max_duration_sec=240.0,
                )
            except GatewayUpgradeAuthError:
                self.db.update_account(account_id, {"cached_tokens_enc": None})
                _push("stream_error", {"reason": "auth_retry"})
            except CookieExpiredError:
                self._nudge_account_on_confirmed_cookie_expiry(account_id)
                _push("stream_error", {"reason": "cookie_expired"})
            except SessionNotFoundError:
                try:
                    loop.call_soon_threadsafe(_mark_session_missing)
                except RuntimeError:
                    pass
            except Exception as exc:
                if not stop_event.is_set():
                    _push(
                        "stream_error",
                        {"reason": "upstream_error", "detail": sanitize_error(str(exc), max_len=100)},
                    )
            finally:
                try:
                    loop.call_soon_threadsafe(_enqueue, None)
                except RuntimeError:
                    pass

        thread = threading.Thread(
            target=_worker,
            name=f"tc-stream-{chat_id[:10]}",
            daemon=True,
        )
        thread.start()

        try:
            while not stop_event.is_set() and missing_session_cleanup is None:
                if is_disconnected is not None and await is_disconnected():
                    break
                latest = self.db.get_test_chat_session(chat_id)
                if not latest or latest["state"] != TestChatState.ACTIVE.value or latest["expires_at"] <= time.time():
                    break
                try:
                    item = await asyncio.wait_for(q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    if is_disconnected is not None and await is_disconnected():
                        break
                    yield ": ping\n\n"
                    continue
                if stop_event.is_set() or missing_session_cleanup is not None:
                    break
                if item is None:
                    yield 'event: stream_end\ndata: {"reason":"closed"}\n\n'
                    break
                ev_name, payload = item
                yield f"event: {ev_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
            if missing_session_cleanup is not None and not stop_event.is_set():
                await asyncio.shield(missing_session_cleanup)
                yield 'event: stream_error\ndata: {"reason":"session_not_found"}\n\n'
        finally:
            stop_event.set()
            if self._test_chat_streams.get(chat_id) is stop_event:
                self._test_chat_streams.pop(chat_id, None)

    async def open_test_chat_media_stream(
        self,
        chat_id: str,
        media_id: str,
        *,
        download: bool = False,
        is_disconnected: Callable[[], Awaitable[bool]] | None = None,
    ) -> tuple[dict[str, str], AsyncIterator[bytes]]:
        """Stream an allowlisted volatile sandbox media file directly from VM to browser."""
        stream_ctx = await self.prepare_test_chat_stream(chat_id)
        ref = (self._test_chat_media.get(chat_id) or {}).get(media_id)
        if ref is None:
            raise MediaNotFoundError(f"Media `{media_id}` not found in Test Chat `{chat_id}`")
        if ref.byte_len is not None and ref.byte_len > self._test_chat_media_max_bytes:
            raise MediaTooLargeError(
                f"Media exceeds {self._test_chat_media_max_bytes // (1024 * 1024)} MB limit"
            )

        active_media_count = sum(len(s) for s in self._test_chat_media_streams.values())
        if active_media_count >= self._max_test_chat_media_streams:
            raise RateLimitError("Too many concurrent Test Chat media streams")

        stop_event = threading.Event()
        stream_set = self._test_chat_media_streams.setdefault(chat_id, set())
        stream_set.add(stop_event)

        loop = asyncio.get_running_loop()
        q: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=16)
        headers_ready = asyncio.Event()
        meta: dict[str, Any] = {"ct": ref.mime or "", "cl": ref.byte_len, "err": None}

        def _on_headers(ct: str, cl: int | None) -> None:
            meta["ct"] = ct
            if cl is not None:
                meta["cl"] = cl
            try:
                loop.call_soon_threadsafe(headers_ready.set)
            except RuntimeError:
                pass

        def _enqueue(data: bytes | None) -> None:
            if stop_event.is_set() or data == b"":
                return
            put = q.put(data)
            try:
                fut = asyncio.run_coroutine_threadsafe(put, loop)
            except RuntimeError:
                put.close()
                return
            while not stop_event.is_set():
                try:
                    fut.result(timeout=0.3)
                    return
                except concurrent.futures.TimeoutError:
                    continue
                except Exception:
                    return
            fut.cancel()

        def _worker() -> None:
            try:
                self.client.stream_test_media_sync(
                    stream_ctx["cookies"],
                    stream_ctx["vm_id"],
                    stream_ctx["access_token"],
                    stream_ctx["hatch_token"],
                    ref.path,
                    stop_event,
                    _on_headers,
                    _enqueue,
                    max_bytes=self._test_chat_media_max_bytes,
                    fallback_mime=ref.mime,
                )
            except GatewayUpgradeAuthError as exc:
                self.db.update_account(stream_ctx["account_id"], {"cached_tokens_enc": None})
                meta["err"] = exc
            except CookieExpiredError as exc:
                self._nudge_account_on_confirmed_cookie_expiry(stream_ctx["account_id"])
                meta["err"] = exc
            except Exception as exc:
                meta["err"] = exc
            finally:
                try:
                    loop.call_soon_threadsafe(headers_ready.set)
                    _enqueue(None)
                except RuntimeError:
                    pass

        thread = threading.Thread(
            target=_worker,
            name=f"tc-media-{media_id[:8]}",
            daemon=True,
        )

        def _cleanup_registration() -> None:
            stop_event.set()
            s = self._test_chat_media_streams.get(chat_id)
            if s is not None:
                s.discard(stop_event)
                if not s:
                    self._test_chat_media_streams.pop(chat_id, None)

        try:
            thread.start()
            await asyncio.wait_for(headers_ready.wait(), timeout=20.0)
            if meta["err"] is not None:
                raise meta["err"]
        except BaseException:
            _cleanup_registration()
            raise

        safe_ct, inline_allowed = safe_media_content_type(
            str(meta.get("ct") or ""), ref.label or ref.path
        )
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", ref.label or "media").strip("._") or "media"
        if not os.path.splitext(safe_name)[1]:
            path_ext = os.path.splitext(ref.path.split("?", 1)[0])[1].lower()
            if not re.fullmatch(r"\.[a-z0-9]{1,8}", path_ext):
                path_ext = mimetypes.guess_extension(safe_ct) or ""
            if path_ext and re.fullmatch(r"\.[a-z0-9]{1,8}", path_ext):
                safe_name = f"{safe_name}{path_ext}"
        disp = "attachment" if (download or not inline_allowed) else "inline"
        resp_headers: dict[str, str] = {
            "Content-Type": safe_ct,
            "Content-Disposition": f'{disp}; filename="{safe_name}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Accel-Buffering": "no",
        }
        if isinstance(meta.get("cl"), int) and meta["cl"] >= 0:
            resp_headers["Content-Length"] = str(meta["cl"])

        def _session_active() -> bool:
            latest = self.db.get_test_chat_session(chat_id)
            return bool(
                latest
                and latest["state"] == TestChatState.ACTIVE.value
                and latest["expires_at"] > time.time()
            )

        async def _body_gen() -> AsyncIterator[bytes]:
            try:
                while not stop_event.is_set():
                    if is_disconnected is not None and await is_disconnected():
                        break
                    if not _session_active():
                        break
                    try:
                        chunk = await asyncio.wait_for(q.get(), timeout=1.0)
                    except asyncio.TimeoutError:
                        continue  # Recheck stop/disconnect even if the worker is blocked upstream.
                    if stop_event.is_set() or not _session_active():
                        break
                    if chunk is None:
                        if meta["err"] is not None:
                            raise TransientGatewayError("Test Chat media stream interrupted")
                        break
                    yield chunk
            finally:
                _cleanup_registration()

        return resp_headers, _body_gen()

    async def _attempt_remote_delete_locked(
        self,
        chat_id: str,
        acc: dict[str, Any],
        *,
        target_vm_id: str,
        muse_session_id: str,
        allow_wake: bool,
    ) -> tuple[bool, str | None]:
        """Caller MUST hold AccountRuntime.lock and a limiter slot."""
        cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
        deadline = time.monotonic() + (22.0 if allow_wake else 12.0)
        try:
            await self._execute_with_bounded_wake(
                account_id=acc["id"],
                row=acc,
                cookies=cookies,
                vm_id=target_vm_id,
                deadline=deadline,
                wake_cap_sec=12.0,
                allow_wake=allow_wake,
                op_cap_sec=12.0,
                op_fn=lambda at, ht, to: self._run_io(
                    self.client.delete_test_session_sync,
                    cookies,
                    target_vm_id,
                    at,
                    ht,
                    muse_session_id,
                    to,
                ),
            )
            self.db.delete_test_chat_session(chat_id)
            return True, None
        except CookieExpiredError:
            self._nudge_account_on_confirmed_cookie_expiry(acc["id"])
            sess = self.db.get_test_chat_session(chat_id)
            attempts = int((sess or {}).get("cleanup_attempts") or 0) + 1
            self.db.update_test_chat_session(
                chat_id,
                {
                    "state": TestChatState.CLOSING.value,
                    "cleanup_attempts": attempts,
                    "last_error_code": "COOKIE_EXPIRED",
                    "next_cleanup_at": time.time() + 300.0,
                },
            )
            return False, "COOKIE_EXPIRED"
        except RateLimitError as rl_exc:
            await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
            sess = self.db.get_test_chat_session(chat_id)
            attempts = int((sess or {}).get("cleanup_attempts") or 0) + 1
            delay = full_jitter_backoff(
                attempts, base=15.0, cap=600.0, retry_after=rl_exc.retry_after_sec
            )
            self.db.update_test_chat_session(
                chat_id,
                {
                    "state": TestChatState.CLOSING.value,
                    "cleanup_attempts": attempts,
                    "last_error_code": "RATE_LIMITED",
                    "next_cleanup_at": time.time() + delay,
                },
            )
            return False, "RATE_LIMITED"
        except (VmSleepingError, GatewayWakeNeededError):
            sess = self.db.get_test_chat_session(chat_id)
            attempts = int((sess or {}).get("cleanup_attempts") or 0) + 1
            delay = full_jitter_backoff(attempts, base=15.0, cap=600.0)
            self.db.update_test_chat_session(
                chat_id,
                {
                    "state": TestChatState.CLOSING.value,
                    "cleanup_attempts": attempts,
                    "last_error_code": "VM_SLEEPING",
                    "next_cleanup_at": time.time() + delay,
                },
            )
            return False, "VM_SLEEPING"
        except TransientGatewayError as exc:
            logger.warning(
                "Test chat remote delete failed for %s: %s",
                acc["id"],
                sanitize_error(str(exc), max_len=140),
            )
            sess = self.db.get_test_chat_session(chat_id)
            attempts = int((sess or {}).get("cleanup_attempts") or 0) + 1
            delay = full_jitter_backoff(attempts, base=15.0, cap=600.0)
            self.db.update_test_chat_session(
                chat_id,
                {
                    "state": TestChatState.CLOSING.value,
                    "cleanup_attempts": attempts,
                    "last_error_code": "TRANSIENT_ERROR",
                    "next_cleanup_at": time.time() + delay,
                },
            )
            return False, "TRANSIENT_ERROR"

    async def close_test_chat(
        self, chat_id: str, *, force_dismiss_unknown: bool = False
    ) -> TestChatCloseResponse:
        return await self._run_shielded_test_chat(
            self._close_test_chat_impl(
                chat_id, force_dismiss_unknown=force_dismiss_unknown
            )
        )

    async def _close_test_chat_impl(
        self, chat_id: str, *, force_dismiss_unknown: bool = False
    ) -> TestChatCloseResponse:
        self._stop_test_chat_stream(chat_id)
        self._clear_test_chat_ram(chat_id)
        sess = self.db.get_test_chat_session(chat_id)
        if not sess:
            return TestChatCloseResponse(
                chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
            )

        state = sess["state"]
        if state == TestChatState.NEW.value:
            if self.db.delete_test_chat_session(
                chat_id, expected_states=(TestChatState.NEW.value,)
            ):
                return TestChatCloseResponse(
                    chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                )
            sess = self.db.get_test_chat_session(chat_id)
            if not sess:
                return TestChatCloseResponse(
                    chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                )
            state = sess["state"]

        if state == TestChatState.STARTING.value:
            cas = self.db.update_test_chat_session(
                chat_id,
                {"state": TestChatState.CLOSING_STARTING.value},
                expected_states=(TestChatState.STARTING.value,),
            )
            if cas is not None:
                await self.broker.publish(
                    "system_updated", self.get_system_status().model_dump()
                )
                return TestChatCloseResponse(
                    chat_id=chat_id,
                    deleted=False,
                    state=TestChatState.CLOSING_STARTING.value,
                    pending_cleanup=True,
                )
            sess = self.db.get_test_chat_session(chat_id)
            if not sess:
                return TestChatCloseResponse(
                    chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                )
            state = sess["state"]

        if state == TestChatState.CLOSING_STARTING.value:
            return TestChatCloseResponse(
                chat_id=chat_id,
                deleted=False,
                state=TestChatState.CLOSING_STARTING.value,
                pending_cleanup=True,
            )

        if state == TestChatState.START_UNKNOWN.value:
            if force_dismiss_unknown:
                self.db.delete_test_chat_session(chat_id)
                await self.broker.publish(
                    "system_updated", self.get_system_status().model_dump()
                )
                return TestChatCloseResponse(
                    chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                )
            return TestChatCloseResponse(
                chat_id=chat_id,
                deleted=False,
                state=TestChatState.START_UNKNOWN.value,
                pending_cleanup=True,
                error_code="START_UNKNOWN",
            )

        # ACTIVE or CLOSING -> record durable close intent and attempt remote delete
        self.db.update_test_chat_session(
            chat_id,
            {"state": TestChatState.CLOSING.value, "next_cleanup_at": time.time()},
        )
        account_id = sess["account_id"]
        async with self.limiter.interactive_slot():
            async with self._runtime(account_id).lock:
                latest = self.db.get_test_chat_session(chat_id)
                if not latest:
                    await self.broker.publish(
                        "system_updated", self.get_system_status().model_dump()
                    )
                    return TestChatCloseResponse(
                        chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                    )
                muse_session_id = (latest.get("muse_session_id") or "").strip()
                if not muse_session_id:
                    self.db.delete_test_chat_session(chat_id)
                    await self.broker.publish(
                        "system_updated", self.get_system_status().model_dump()
                    )
                    return TestChatCloseResponse(
                        chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                    )
                acc = self.db.get_account(account_id)
                if not acc:
                    self.db.delete_test_chat_session(chat_id)
                    return TestChatCloseResponse(
                        chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
                    )
                deleted, err_code = await self._attempt_remote_delete_locked(
                    chat_id,
                    acc,
                    target_vm_id=latest["vm_id"],
                    muse_session_id=muse_session_id,
                    allow_wake=True,
                )

        await self.broker.publish("system_updated", self.get_system_status().model_dump())
        if deleted:
            return TestChatCloseResponse(
                chat_id=chat_id, deleted=True, state="deleted", pending_cleanup=False
            )
        return TestChatCloseResponse(
            chat_id=chat_id,
            deleted=False,
            state=TestChatState.CLOSING.value,
            pending_cleanup=True,
            error_code=err_code,
        )

    async def sweep_test_chat_sessions(self, now: float | None = None) -> int:
        """Expire idle Test Chat sessions under account lock and retry deferred deletes."""
        now = time.time() if now is None else now
        for expired_new_cid in self.db.delete_expired_new_test_chats(now):
            self._clear_test_chat_ram(expired_new_cid)

        candidates_by_id: dict[str, dict[str, Any]] = {}
        for row in self.db.list_expired_active_test_chats(now):
            candidates_by_id[row["chat_id"]] = row
        for row in self.db.list_due_test_chat_cleanups(now):
            candidates_by_id[row["chat_id"]] = row

        changed = False
        cleaned = 0
        for row in candidates_by_id.values():
            cid = row["chat_id"]
            account_id = row["account_id"]
            acc_pre = self.db.get_account(account_id)
            if not acc_pre or (
                acc_pre["status"] == AccountStatus.COOKIE_EXPIRED.value
                and row["state"] != TestChatState.CLOSING_STARTING.value
            ):
                continue

            async with self.limiter.background_slot():
                async with self._runtime(account_id).lock:
                    latest = self.db.get_test_chat_session(cid)
                    if not latest:
                        continue
                    sid = (latest.get("muse_session_id") or "").strip()
                    if latest["state"] == TestChatState.ACTIVE.value:
                        if latest["expires_at"] > now:
                            continue
                        self.db.update_test_chat_session(
                            cid,
                            {"state": TestChatState.CLOSING.value, "next_cleanup_at": now},
                            expected_states=(TestChatState.ACTIVE.value,),
                        )
                        self._stop_test_chat_stream(cid)
                        self._clear_test_chat_ram(cid)
                        changed = True
                    elif latest["state"] == TestChatState.CLOSING.value:
                        due_at = latest.get("next_cleanup_at")
                        if due_at is not None and due_at > now:
                            continue
                    elif latest["state"] == TestChatState.CLOSING_STARTING.value:
                        if latest["expires_at"] > now:
                            continue
                        # The account lock ensures no start is still writing the session ID.
                        self._stop_test_chat_stream(cid)
                        self._clear_test_chat_ram(cid)
                        changed = True
                        if not sid:
                            self.db.update_test_chat_session(
                                cid,
                                {
                                    "state": TestChatState.START_UNKNOWN.value,
                                    "last_error_code": "START_UNKNOWN",
                                    "next_cleanup_at": None,
                                },
                            )
                            continue
                        self.db.update_test_chat_session(
                            cid, {"state": TestChatState.CLOSING.value, "next_cleanup_at": now}
                        )
                    else:
                        continue

                    acc = self.db.get_account(account_id)
                    if not acc or acc["status"] == AccountStatus.COOKIE_EXPIRED.value:
                        continue
                    if not sid:
                        self.db.delete_test_chat_session(cid)
                        cleaned += 1
                        changed = True
                        continue
                    deleted, err_code = await self._attempt_remote_delete_locked(
                        cid,
                        acc,
                        target_vm_id=latest["vm_id"],
                        muse_session_id=sid,
                        allow_wake=True,
                    )
                    if deleted:
                        cleaned += 1
                        changed = True
                    else:
                        logger.warning(
                            "Test chat orphan cleanup deferred for %s: %s",
                            account_id,
                            err_code,
                        )
        if changed:
            await self.broker.publish("system_updated", self.get_system_status().model_dump())
        return cleaned

    # -- Ephemeral Test Call (Cosmos WebRTC Signaling Broker) ---------------

    async def _run_shielded_voice_call(self, coro: Awaitable[Any]) -> Any:
        task = asyncio.create_task(coro)
        self._active_voice_tasks.add(task)
        task.add_done_callback(self._active_voice_tasks.discard)
        return await asyncio.shield(task)

    async def get_test_call_capabilities(
        self, account_id: str
    ) -> TestCallCapabilitiesResponse:
        row = self.db.get_account(account_id)
        if not row:
            raise AccountNotFoundError(account_id)
        if not row["enabled"] or row["status"] != AccountStatus.ALIVE.value:
            raise TestCallInvalidStateError(
                f"Account `{account_id}` must be ALIVE to check voice capabilities (current: {row['status']})."
            )
        vm_id = (row.get("vm_id") or "").strip()
        if not vm_id:
            raise TestCallInvalidStateError(f"Account `{account_id}` has no VM ID yet.")

        async with self.limiter.interactive_slot():
            async with self._runtime(account_id).lock:
                acc = self.db.get_account(account_id)
                if not acc:
                    raise AccountNotFoundError(account_id)
                if not acc["enabled"] or acc["status"] != AccountStatus.ALIVE.value:
                    raise TestCallInvalidStateError(
                        f"Account `{account_id}` is no longer ALIVE ({acc['status']})."
                    )
                cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
                tok_cached, tok_age = self._token_cache_diag(acc)
                deadline = time.monotonic() + 25.0
                try:
                    res, woke_vm, wake_ms = await self._execute_with_bounded_wake(
                        account_id=account_id,
                        row=acc,
                        cookies=cookies,
                        vm_id=vm_id,
                        deadline=deadline,
                        wake_cap_sec=15.0,
                        allow_wake=True,
                        op_cap_sec=12.0,
                        op_fn=lambda at, ht, to: self._run_io(
                            self.client.fetch_voice_capabilities_sync,
                            cookies,
                            vm_id,
                            at,
                            ht,
                            to,
                        ),
                    )
                except CookieExpiredError:
                    self._nudge_account_on_confirmed_cookie_expiry(account_id)
                    raise
                except RateLimitError as rl_exc:
                    await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                    raise
                ep = res.get("endpoint") or {}
                voice_logger.info(
                    "voice_capabilities account=%s vm=%s wss_route=%s cosmos_enabled=%s woke_vm=%s wake_ms=%s since_last_wake=%s token_cached=%s token_age_sec=%s",
                    account_id,
                    vm_id,
                    res.get("wss_route") or "unknown",
                    bool(res.get("cosmos_enabled")),
                    woke_vm,
                    wake_ms,
                    self._since_last_wake_str(account_id),
                    tok_cached,
                    tok_age,
                )
                return TestCallCapabilitiesResponse(
                    account_id=account_id,
                    vm_id=vm_id,
                    cosmos_enabled=bool(res.get("cosmos_enabled")),
                    endpoint_host=ep.get("host"),
                    endpoint_port=ep.get("port"),
                    vip_type=ep.get("vip_type"),
                    active_voice=res.get("active_voice"),
                    woke_vm=woke_vm,
                    wake_ms=wake_ms,
                )

    async def start_test_call(self, req: TestCallStartRequest) -> TestCallStartResponse:
        return await self._run_shielded_voice_call(self._start_test_call_impl(req))

    async def _start_test_call_impl(
        self, req: TestCallStartRequest
    ) -> TestCallStartResponse:
        offer_info = parse_offer_sdp(req.offer_sdp)
        account_id = req.account_id
        acc_pre = self.db.get_account(account_id)
        if not acc_pre:
            raise AccountNotFoundError(account_id)
        if not acc_pre["enabled"] or acc_pre["status"] != AccountStatus.ALIVE.value:
            raise TestCallInvalidStateError(
                f"Account `{account_id}` must be ALIVE to start Test Call (current: {acc_pre['status']})."
            )
        vm_id = (acc_pre.get("vm_id") or "").strip()
        if not vm_id:
            raise TestCallInvalidStateError(f"Account `{account_id}` has no VM ID yet.")

        call_id = f"vc-{secrets.token_hex(12)}"
        remote_call_id = str(uuid.uuid4())
        client_session_id = str(secrets.randbits(32))
        now = time.time()
        ttl = float(self.settings.warden_test_call_heartbeat_ttl_sec)
        max_dur = float(self.settings.warden_test_call_max_duration_sec)

        existing_row, conflict_reason = self.db.reserve_test_voice_call(
            {
                "call_id": call_id,
                "client_call_key": req.client_call_key,
                "account_id": account_id,
                "vm_id": vm_id,
                "isolated_session": req.isolated_session,
                "muse_session_id": None,
                "remote_call_id": remote_call_id,
                "client_session_id": client_session_id,
                "state": TestCallState.STARTING.value,
                "join_sent": False,
                "last_heartbeat_at": now,
                "expires_at": now + ttl,
                "max_ends_at": now + max_dur,
                "created_at": now,
            },
            max_concurrent=self.settings.warden_test_call_max_concurrent,
        )
        if conflict_reason == "duplicate_key":
            raise TestCallConflictError(
                "Duplicate client_call_key; inspect existing call or generate a new key.",
                call_id=(existing_row or {}).get("call_id"),
                state=(existing_row or {}).get("state"),
            )
        if conflict_reason == "account_busy":
            raise TestCallConflictError(
                f"Account `{account_id}` already has an active or ending Test Call.",
                call_id=(existing_row or {}).get("call_id"),
                state=(existing_row or {}).get("state"),
            )
        if conflict_reason == "capacity_full":
            raise TestCallConflictError(
                "Maximum concurrent Test Calls reached; hang up another call first."
            )

        cancel_ev = threading.Event()
        self._voice_setup_cancels[call_id] = cancel_ev
        res: dict[str, Any] | None = None
        woke_vm = False
        wake_ms: int | None = None
        tok_cached = False
        tok_age: float | None = None
        try:
            async with self._voice_call_lock(call_id):
                try:
                    if cancel_ev.is_set():
                        self.db.delete_test_voice_call(
                            call_id, expected_states=(TestCallState.STARTING.value,)
                        )
                        raise TestCallInvalidStateError(
                            "Test call was cancelled before signaling started."
                        )
                    async with self.limiter.interactive_slot():
                        async with self._runtime(account_id).lock:
                            cur = self.db.get_test_voice_call(call_id)
                            if (
                                not cur
                                or cur["state"] != TestCallState.STARTING.value
                                or cancel_ev.is_set()
                            ):
                                raise TestCallInvalidStateError(
                                    "Test call was cancelled before signaling started."
                                )
                            acc = self.db.get_account(account_id)
                            if not acc:
                                raise AccountNotFoundError(account_id)
                            if not acc["enabled"] or acc["status"] != AccountStatus.ALIVE.value:
                                raise TestCallInvalidStateError(
                                    f"Account `{account_id}` is no longer ALIVE ({acc['status']})."
                                )
                            cookies = self.secret_box.decrypt_str(acc["cookies_enc"])
                            tok_cached, tok_age = self._token_cache_diag(acc)
                            deadline = time.monotonic() + 35.0
                            res, woke_vm, wake_ms = await self._execute_with_bounded_wake(
                                account_id=account_id,
                                row=acc,
                                cookies=cookies,
                                vm_id=vm_id,
                                deadline=deadline,
                                wake_cap_sec=18.0,
                                allow_wake=True,
                                op_cap_sec=18.0,
                                op_fn=lambda at, ht, to: self._run_io(
                                    self.client.open_and_join_voice_call_sync,
                                    cookies,
                                    vm_id,
                                    at,
                                    ht,
                                    offer_info=offer_info,
                                    remote_call_id=remote_call_id,
                                    client_session_id=client_session_id,
                                    isolated_session=req.isolated_session,
                                    transport_mode=req.transport_mode,
                                    should_cancel=cancel_ev.is_set,
                                    on_side_session_created=lambda sid: (
                                        self.db.update_test_voice_call(
                                            call_id,
                                            {"muse_session_id": sid},
                                            expected_states=(TestCallState.STARTING.value,),
                                        )
                                        is not None
                                    ),
                                    on_before_join=lambda: (
                                        False
                                        if cancel_ev.is_set()
                                        else (
                                            self.db.update_test_voice_call(
                                                call_id,
                                                {"join_sent": True, "started_at": time.time()},
                                                expected_states=(TestCallState.STARTING.value,),
                                            )
                                            is not None
                                        )
                                    ),
                                    timeout=to,
                                ),
                            )
                except Exception as exc:
                    if res and res.get("gw") is not None:
                        try:
                            res["gw"].close()
                        except Exception:
                            pass
                    latest = self.db.get_test_voice_call(call_id)
                    err_t = time.time()
                    started_unknown = False
                    join_not_admitted = isinstance(exc, VoiceJoinRejectedError) or (
                        isinstance(exc, RateLimitError)
                        and bool(getattr(exc, "join_not_admitted", False))
                    )
                    side_already_deleted = bool(getattr(exc, "side_session_deleted", False))
                    if latest:
                        if join_not_admitted:
                            if latest.get("muse_session_id") and not side_already_deleted:
                                err_code = (
                                    getattr(exc, "error_code", None) or type(exc).__name__
                                )[:40]
                                self.db.update_test_voice_call(
                                    call_id,
                                    {
                                        "state": TestCallState.DELETING_SESSION.value,
                                        "join_sent": False,
                                        "ended_at": err_t,
                                        "next_cleanup_at": err_t,
                                        "last_error_code": err_code,
                                    },
                                )
                            else:
                                self.db.delete_test_voice_call(call_id)
                        elif latest["join_sent"]:
                            self.db.update_test_voice_call(
                                call_id,
                                {
                                    "state": TestCallState.ENDING_CALL.value,
                                    "ended_at": err_t,
                                    "next_cleanup_at": err_t,
                                    "last_error_code": type(exc).__name__[:40],
                                },
                            )
                        elif latest.get("muse_session_id"):
                            self.db.update_test_voice_call(
                                call_id,
                                {
                                    "state": TestCallState.DELETING_SESSION.value,
                                    "ended_at": err_t,
                                    "next_cleanup_at": err_t,
                                    "last_error_code": type(exc).__name__[:40],
                                },
                            )
                        elif isinstance(exc, SessionStartUnknownError):
                            self.db.update_test_voice_call(
                                call_id,
                                {
                                    "state": TestCallState.START_UNKNOWN.value,
                                    "last_error_code": "START_UNKNOWN",
                                    "next_cleanup_at": None,
                                },
                            )
                            started_unknown = True
                        else:
                            self.db.delete_test_voice_call(call_id)
                    voice_logger.warning(
                        "voice_call_start_err account=%s call_id=%s vm=%s wss_route=%s isolated=%s join_not_admitted=%s side_deleted=%s since_last_wake=%s token_cached=%s token_age_sec=%s err=%s status=%s code=%s",
                        account_id,
                        call_id,
                        vm_id,
                        getattr(exc, "wss_route", None) or "unknown",
                        req.isolated_session,
                        join_not_admitted,
                        side_already_deleted,
                        self._since_last_wake_str(account_id),
                        tok_cached,
                        tok_age,
                        type(exc).__name__,
                        getattr(exc, "status", None),
                        getattr(exc, "error_code", None),
                    )
                    if isinstance(exc, CookieExpiredError):
                        self._nudge_account_on_confirmed_cookie_expiry(account_id)
                    elif isinstance(exc, RateLimitError):
                        await self.limiter.on_rate_limit(exc.retry_after_sec)
                    await self.broker.publish("system_updated", self.get_system_status().model_dump())
                    if started_unknown:
                        raise TestCallStartUnknownError(
                            "Muse side-chat setup status is unknown; inspect or force-dismiss this call.",
                            call_id=call_id,
                        ) from exc
                    if isinstance(exc, VoiceCallCancelledError):
                        raise TestCallInvalidStateError(
                            "Test call was cancelled during setup."
                        ) from exc
                    raise

                assert res is not None
                finish_now = time.time()
                if cancel_ev.is_set():
                    self.db.update_test_voice_call(
                        call_id,
                        {
                            "state": TestCallState.ENDING_CALL.value,
                            "ended_at": finish_now,
                            "next_cleanup_at": finish_now,
                            "last_error_code": "CANCELLED_DURING_SETUP",
                        },
                        expected_states=(TestCallState.STARTING.value,),
                    )
                    self._active_voice_gws[call_id] = _HeldVoiceGateway(
                        gw=res["gw"],
                        lock=threading.Lock(),
                        last_ping_at=time.monotonic(),
                    )
                    await self.broker.publish("system_updated", self.get_system_status().model_dump())
                    raise TestCallInvalidStateError("Test call was ended during setup.")

                max_ends_at = finish_now + max_dur
                expires_at = min(finish_now + ttl, max_ends_at)
                activated = self.db.update_test_voice_call(
                    call_id,
                    {
                        "state": TestCallState.ACTIVE.value,
                        "started_at": res["started_at"],
                        "last_heartbeat_at": finish_now,
                        "expires_at": expires_at,
                        "max_ends_at": max_ends_at,
                    },
                    expected_states=(TestCallState.STARTING.value,),
                )
                if activated is None:
                    try:
                        res["gw"].close()
                    except Exception:
                        pass
                    self.db.update_test_voice_call(
                        call_id,
                        {
                            "state": TestCallState.ENDING_CALL.value,
                            "ended_at": finish_now,
                            "next_cleanup_at": finish_now,
                        },
                    )
                    await self._run_voice_cleanup_fresh_locked_call(call_id, allow_wake=True, interactive=True)
                    raise TestCallInvalidStateError("Test call ended concurrently during setup.")

                self._active_voice_gws[call_id] = _HeldVoiceGateway(
                    gw=res["gw"],
                    lock=threading.Lock(),
                    last_ping_at=time.monotonic(),
                )
        finally:
            self._voice_setup_cancels.pop(call_id, None)

        ep = res.get("endpoint") or {}
        reply_meta = res.get("reply_meta") or {}
        voice_logger.info(
            "voice_call_start_ok account=%s call_id=%s vm=%s wss_route=%s isolated=%s woke_vm=%s wake_ms=%s since_last_wake=%s token_cached=%s token_age_sec=%s",
            account_id,
            call_id,
            vm_id,
            res.get("wss_route") or "unknown",
            req.isolated_session,
            woke_vm,
            wake_ms,
            self._since_last_wake_str(account_id),
            tok_cached,
            tok_age,
        )
        return TestCallStartResponse(
            call_id=call_id,
            account_id=account_id,
            vm_id=vm_id,
            state=TestCallState.ACTIVE,
            answer_sdp=res["answer_sdp"],
            isolated_session=req.isolated_session,
            muse_session_id=activated.get("muse_session_id"),
            opus_pt=offer_info["opus_pt"],
            opus_pt_matches_cosmos=offer_info["opus_pt_matches_cosmos"],
            active_voice=res.get("active_voice"),
            endpoint_meta={
                "host": ep.get("host"),
                "port": ep.get("port"),
                "vip_type": ep.get("vip_type"),
                "vip_ip4": reply_meta.get("vip_ip4") or ep.get("ip4"),
                "vip_ip6": reply_meta.get("vip_ip6") or ep.get("ip6"),
                "transport_mode": req.transport_mode,
            },
            heartbeat_interval_sec=self.settings.warden_test_call_heartbeat_interval_sec,
            max_duration_sec=self.settings.warden_test_call_max_duration_sec,
            expires_at=expires_at,
            max_ends_at=max_ends_at,
            server_now=finish_now,
            woke_vm=woke_vm,
            wake_ms=wake_ms,
        )

    async def heartbeat_test_call(self, call_id: str) -> TestCallHeartbeatResponse:
        row = self.db.get_test_voice_call(call_id)
        if not row:
            raise TestCallNotFoundError(call_id)
        if row["state"] != TestCallState.ACTIVE.value:
            raise TestCallInvalidStateError(
                f"Test call `{call_id}` is in state `{row['state']}`."
            )
        now = time.time()
        if now >= row["expires_at"]:
            raise TestCallInvalidStateError("Test call heartbeat lease has already expired.")
        if now >= row["max_ends_at"]:
            raise TestCallInvalidStateError("Test call reached maximum duration.")

        new_expires = min(
            now + float(self.settings.warden_test_call_heartbeat_ttl_sec),
            row["max_ends_at"],
        )
        updated = self.db.update_test_voice_call(
            call_id,
            {"last_heartbeat_at": now, "expires_at": new_expires},
            expected_states=(TestCallState.ACTIVE.value,),
            require_unexpired_at=now,
        )
        if updated is None:
            raise TestCallInvalidStateError("Test call expired or ended concurrently.")

        gateway_alive = True
        held = self._active_voice_gws.get(call_id)
        if held is None:
            gateway_alive = False
        elif time.monotonic() - held.last_ping_at >= 45.0:
            def _ping_if_free() -> bool:
                if not held.lock.acquire(blocking=False):
                    return True
                try:
                    ok = self.client.ping_voice_gateway_sync(held.gw, timeout=5.0)
                    if ok:
                        held.last_ping_at = time.monotonic()
                    return ok
                finally:
                    held.lock.release()

            gateway_alive = await self._run_io(_ping_if_free)

        return TestCallHeartbeatResponse(
            call_id=call_id,
            state=TestCallState.ACTIVE,
            expires_at=updated["expires_at"],
            max_ends_at=updated["max_ends_at"],
            server_now=now,
            gateway_alive=gateway_alive,
        )

    @staticmethod
    def _row_to_test_call_status(row: dict[str, Any]) -> TestCallStatusResponse:
        state = TestCallState(row["state"])
        return TestCallStatusResponse(
            call_id=row["call_id"],
            account_id=row["account_id"],
            vm_id=row["vm_id"],
            state=state,
            isolated_session=row["isolated_session"],
            muse_session_id=row.get("muse_session_id"),
            join_sent=row["join_sent"],
            pending_cleanup=state
            in (
                TestCallState.ENDING_CALL,
                TestCallState.DELETING_SESSION,
                TestCallState.START_UNKNOWN,
            ),
            expires_at=row["expires_at"],
            max_ends_at=row["max_ends_at"],
            last_error_code=row.get("last_error_code"),
        )

    def get_test_call_status(self, call_id: str) -> TestCallStatusResponse:
        row = self.db.get_test_voice_call(call_id)
        if not row:
            raise TestCallNotFoundError(call_id)
        return self._row_to_test_call_status(row)

    def lookup_test_call(
        self, account_id: str, client_call_key: str | None = None
    ) -> TestCallStatusResponse:
        if not self.db.get_account(account_id):
            raise AccountNotFoundError(account_id)
        if client_call_key:
            row = self.db.get_test_voice_call_by_account_and_key(account_id, client_call_key)
        else:
            row = self.db.get_latest_test_voice_call_for_account(account_id)
        if not row:
            raise TestCallNotFoundError(client_call_key or account_id)
        return self._row_to_test_call_status(row)

    async def end_test_call(
        self, call_id: str, *, force_dismiss_unknown: bool = False
    ) -> TestCallEndResponse:
        return await self._run_shielded_voice_call(
            self._end_test_call_impl(
                call_id, force_dismiss_unknown=force_dismiss_unknown
            )
        )

    async def _end_test_call_impl(
        self, call_id: str, *, force_dismiss_unknown: bool = False
    ) -> TestCallEndResponse:
        cancel_ev = self._voice_setup_cancels.get(call_id)
        if cancel_ev is not None:
            cancel_ev.set()
        async with self._voice_call_lock(call_id):
            held = self._active_voice_gws.pop(call_id, None)
            row = self.db.get_test_voice_call(call_id)
            if not row:
                if held is not None:
                    try:
                        held.gw.close()
                    except Exception:
                        pass
                return TestCallEndResponse(
                    call_id=call_id,
                    ended=True,
                    deleted=True,
                    state="deleted",
                    pending_cleanup=False,
                )

            if row["state"] == TestCallState.START_UNKNOWN.value:
                if force_dismiss_unknown:
                    self.db.delete_test_voice_call(call_id)
                    await self.broker.publish(
                        "system_updated", self.get_system_status().model_dump()
                    )
                    return TestCallEndResponse(
                        call_id=call_id,
                        ended=True,
                        deleted=True,
                        state="deleted",
                        pending_cleanup=False,
                    )
                return TestCallEndResponse(
                    call_id=call_id,
                    ended=True,
                    deleted=False,
                    state=TestCallState.START_UNKNOWN.value,
                    pending_cleanup=True,
                    error_code="START_UNKNOWN",
                )

            now = time.time()
            ended_at = row.get("ended_at") or now
            if row["state"] in (
                TestCallState.STARTING.value,
                TestCallState.ACTIVE.value,
            ):
                sid = (row.get("muse_session_id") or "").strip() or None
                if row["join_sent"]:
                    self.db.update_test_voice_call(
                        call_id,
                        {
                            "state": TestCallState.ENDING_CALL.value,
                            "ended_at": ended_at,
                            "cleanup_attempts": 0,
                            "next_cleanup_at": now,
                        },
                        expected_states=(
                            TestCallState.STARTING.value,
                            TestCallState.ACTIVE.value,
                        ),
                    )
                elif row["isolated_session"] and sid:
                    self.db.update_test_voice_call(
                        call_id,
                        {
                            "state": TestCallState.DELETING_SESSION.value,
                            "ended_at": ended_at,
                            "cleanup_attempts": 0,
                            "next_cleanup_at": now,
                        },
                        expected_states=(
                            TestCallState.STARTING.value,
                            TestCallState.ACTIVE.value,
                        ),
                    )
                else:
                    if held is not None:
                        try:
                            held.gw.close()
                        except Exception:
                            pass
                    self.db.delete_test_voice_call(call_id)
                    await self.broker.publish(
                        "system_updated", self.get_system_status().model_dump()
                    )
                    return TestCallEndResponse(
                        call_id=call_id,
                        ended=True,
                        deleted=True,
                        state="deleted",
                        pending_cleanup=False,
                    )
            elif row["state"] in (
                TestCallState.ENDING_CALL.value,
                TestCallState.DELETING_SESSION.value,
            ):
                updated_retry = self.db.update_test_voice_call(
                    call_id,
                    {
                        "cleanup_attempts": 0,
                        "next_cleanup_at": now,
                        "last_error_code": None,
                    },
                    expected_states=(
                        TestCallState.ENDING_CALL.value,
                        TestCallState.DELETING_SESSION.value,
                    ),
                )
                if updated_retry is not None:
                    row = updated_retry

            row = self.db.get_test_voice_call(call_id)
            if not row:
                if held is not None:
                    try:
                        held.gw.close()
                    except Exception:
                        pass
                return TestCallEndResponse(
                    call_id=call_id,
                    ended=True,
                    deleted=True,
                    state="deleted",
                    pending_cleanup=False,
                )

            if held is not None:
                def _fast_teardown_on_held(cur_row: dict[str, Any]) -> tuple[str, str | None]:
                    with held.lock:
                        cur_state = cur_row["state"]
                        try:
                            sid = (cur_row.get("muse_session_id") or "").strip() or None
                            if cur_state == TestCallState.ENDING_CALL.value:
                                self.client.end_voice_call_on_gw_sync(
                                    held.gw,
                                    remote_call_id=cur_row["remote_call_id"],
                                    client_session_id=cur_row["client_session_id"],
                                    started_at=cur_row.get("started_at") or cur_row["created_at"],
                                    ended_at=cur_row.get("ended_at") or time.time(),
                                    thread_id=sid if cur_row["isolated_session"] else None,
                                    timeout=10.0,
                                )
                                if cur_row["isolated_session"] and sid:
                                    cur_state = TestCallState.DELETING_SESSION.value
                                    self.db.update_test_voice_call(
                                        call_id,
                                        {
                                            "state": TestCallState.DELETING_SESSION.value,
                                            "cleanup_attempts": 0,
                                            "next_cleanup_at": time.time(),
                                            "last_error_code": None,
                                        },
                                        expected_states=(TestCallState.ENDING_CALL.value,),
                                    )
                                else:
                                    return "deleted", None
                            if cur_state == TestCallState.DELETING_SESSION.value:
                                if not (cur_row["isolated_session"] and sid):
                                    return "deleted", None
                                ok = self.client.delete_voice_session_on_gw_sync(
                                    held.gw, sid, timeout=10.0
                                )
                                if ok:
                                    return "deleted", None
                                return TestCallState.DELETING_SESSION.value, "SESSION_ACTIVE_CONFLICT"
                            return cur_state, None
                        except Exception as exc:
                            return cur_state, type(exc).__name__[:40]
                        finally:
                            held.gw.close()

                fast_state, _fast_err = await self._run_io(_fast_teardown_on_held, row)
                if fast_state == "deleted":
                    self.db.delete_test_voice_call(call_id)
                    await self.broker.publish(
                        "system_updated", self.get_system_status().model_dump()
                    )
                    return TestCallEndResponse(
                        call_id=call_id,
                        ended=True,
                        deleted=True,
                        state="deleted",
                        pending_cleanup=False,
                    )

            deleted, final_state, err_code = await self._run_voice_cleanup_fresh_locked_call(
                call_id, allow_wake=True, interactive=True
            )
            await self.broker.publish("system_updated", self.get_system_status().model_dump())
            return TestCallEndResponse(
                call_id=call_id,
                ended=True,
                deleted=deleted,
                state=final_state,
                pending_cleanup=not deleted,
                error_code=err_code,
            )

    async def _run_voice_cleanup_fresh(
        self,
        call_id: str,
        *,
        allow_wake: bool = True,
        interactive: bool = False,
    ) -> tuple[bool, str, str | None]:
        async with self._voice_call_lock(call_id):
            return await self._run_voice_cleanup_fresh_locked_call(
                call_id, allow_wake=allow_wake, interactive=interactive
            )

    async def _run_voice_cleanup_fresh_locked_call(
        self,
        call_id: str,
        *,
        allow_wake: bool = True,
        interactive: bool = False,
    ) -> tuple[bool, str, str | None]:
        row = self.db.get_test_voice_call(call_id)
        if not row:
            return True, "deleted", None
        account_id = row["account_id"]
        slot = (
            self.limiter.interactive_slot()
            if interactive
            else self.limiter.background_slot()
        )
        async with slot:
            async with self._runtime(account_id).lock:
                acc = self.db.get_account(account_id)
                if not acc:
                    self.db.delete_test_voice_call(call_id)
                    return True, "deleted", None
                return await self._attempt_voice_cleanup_fresh_locked(
                    call_id, acc, allow_wake=allow_wake
                )

    async def _attempt_voice_cleanup_fresh_locked(
        self,
        call_id: str,
        account_row: dict[str, Any],
        *,
        allow_wake: bool,
    ) -> tuple[bool, str, str | None]:
        latest = self.db.get_test_voice_call(call_id)
        if not latest:
            return True, "deleted", None
        state = latest["state"]
        if state not in (
            TestCallState.ENDING_CALL.value,
            TestCallState.DELETING_SESSION.value,
        ):
            return False, state, latest.get("last_error_code")

        account_id = account_row["id"]
        vm_id = latest["vm_id"]
        sid = (latest.get("muse_session_id") or "").strip() or None
        cookies = self.secret_box.decrypt_str(account_row["cookies_enc"])
        deadline = time.monotonic() + 25.0
        attempts_so_far = int(latest.get("cleanup_attempts") or 0)

        try:
            if state == TestCallState.ENDING_CALL.value:
                await self._execute_with_bounded_wake(
                    account_id=account_id,
                    row=account_row,
                    cookies=cookies,
                    vm_id=vm_id,
                    deadline=deadline,
                    wake_cap_sec=12.0,
                    allow_wake=allow_wake,
                    op_cap_sec=10.0,
                    op_fn=lambda at, ht, to: self._run_io(
                        self.client.end_voice_call_fresh_sync,
                        cookies,
                        vm_id,
                        at,
                        ht,
                        remote_call_id=latest["remote_call_id"],
                        client_session_id=latest["client_session_id"],
                        started_at=latest.get("started_at") or latest["created_at"],
                        ended_at=latest.get("ended_at") or time.time(),
                        thread_id=sid if latest["isolated_session"] else None,
                        timeout=to,
                    ),
                )
                if latest["isolated_session"] and sid:
                    state = TestCallState.DELETING_SESSION.value
                    attempts_so_far = 0
                    self.db.update_test_voice_call(
                        call_id,
                        {
                            "state": state,
                            "cleanup_attempts": 0,
                            "next_cleanup_at": time.time(),
                            "last_error_code": None,
                        },
                        expected_states=(TestCallState.ENDING_CALL.value,),
                    )
                else:
                    self.db.delete_test_voice_call(call_id)
                    return True, "deleted", None

            if state == TestCallState.DELETING_SESSION.value:
                if not (latest["isolated_session"] and sid):
                    self.db.delete_test_voice_call(call_id)
                    return True, "deleted", None
                deleted_ok, _, _ = await self._execute_with_bounded_wake(
                    account_id=account_id,
                    row=account_row,
                    cookies=cookies,
                    vm_id=vm_id,
                    deadline=deadline,
                    wake_cap_sec=12.0,
                    allow_wake=allow_wake,
                    op_cap_sec=10.0,
                    op_fn=lambda at, ht, to: self._run_io(
                        self.client.delete_voice_session_fresh_sync,
                        cookies,
                        vm_id,
                        at,
                        ht,
                        sid,
                        to,
                    ),
                )
                if deleted_ok:
                    self.db.delete_test_voice_call(call_id)
                    return True, "deleted", None
                raise TransientGatewayError("Side chat still busy during voice cleanup")
        except CookieExpiredError:
            self._nudge_account_on_confirmed_cookie_expiry(account_id)
            self.db.update_test_voice_call(
                call_id,
                {"next_cleanup_at": None, "last_error_code": "COOKIE_EXPIRED"},
            )
            return False, state, "COOKIE_EXPIRED"
        except RateLimitError as rl_exc:
            await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
            delay = min(600.0, float(rl_exc.retry_after_sec or 30.0))
            attempts = attempts_so_far + 1
            self.db.update_test_voice_call(
                call_id,
                {
                    "cleanup_attempts": attempts,
                    "next_cleanup_at": time.time() + delay,
                    "last_error_code": "RATE_LIMIT",
                },
            )
            return False, state, "RATE_LIMIT"
        except Exception as exc:
            attempts = attempts_so_far + 1
            err_code = type(exc).__name__[:40]
            if attempts >= 12:
                self.db.update_test_voice_call(
                    call_id,
                    {
                        "cleanup_attempts": attempts,
                        "next_cleanup_at": None,
                        "last_error_code": err_code,
                    },
                )
                logger.warning(
                    "Voice call cleanup exhausted retries for %s (%s): %s",
                    call_id,
                    account_id,
                    err_code,
                )
                return False, state, err_code
            backoff = min(600.0, float(5 * (1 << min(attempts - 1, 7))))
            self.db.update_test_voice_call(
                call_id,
                {
                    "cleanup_attempts": attempts,
                    "next_cleanup_at": time.time() + backoff,
                    "last_error_code": err_code,
                },
            )
            return False, state, err_code
        return False, state, None

    async def sweep_test_voice_calls(self, now: float | None = None) -> int:
        """Expire stale/max-duration voice calls and retry deferred cleanups."""
        now = time.time() if now is None else now
        cleaned = 0
        changed = False

        for row in self.db.list_expired_test_voice_calls(now):
            res = await self.end_test_call(row["call_id"])
            changed = True
            if res.deleted:
                cleaned += 1

        for row in self.db.list_due_test_voice_call_cleanups(now):
            acc = self.db.get_account(row["account_id"])
            if acc and acc["status"] == AccountStatus.COOKIE_EXPIRED.value:
                continue
            deleted, _, _ = await self._run_voice_cleanup_fresh(
                row["call_id"], allow_wake=True, interactive=False
            )
            changed = True
            if deleted:
                cleaned += 1

        self._prune_voice_call_locks()
        if changed:
            await self.broker.publish("system_updated", self.get_system_status().model_dump())
        return cleaned
