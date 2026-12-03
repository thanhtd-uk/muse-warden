"""Core MuseAccountService: keep-alive state machine, bulk import, Wake All, Phase 2 chat contract."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import secrets
import time
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .alerts import AlertNotifier
from .config import Settings
from .cookies import CookieParseError, parse_cookies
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
    WakeAllStatusPublic,
)
from .muse_client import (
    BearerRejectedError,
    CookieExpiredError,
    GatewayTimeoutError,
    GatewayWakeNeededError,
    MuseClient,
    RateLimitError,
    TransientGatewayError,
    VmSleepingError,
)
from .runtime import AccountRuntime, AdaptiveLimiter, CircuitBreaker, apply_jitter, full_jitter_backoff
from .sse import EventBroker

logger = logging.getLogger("muse_warden.service")
TOKEN_CACHE_TTL_SEC = 15 * 60


class AccountNotFoundError(KeyError):
    pass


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

    async def shutdown(self) -> None:
        if self._wake_all_task and not self._wake_all_task.done():
            self._wake_all_cancel.set()
            self._wake_all_task.cancel()
            try:
                await self._wake_all_task
            except BaseException:
                pass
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
        eff_interval = row.get("wake_interval_sec") or self.settings.warden_default_interval_sec
        return AccountPublic(
            id=row["id"],
            name=row["name"],
            notes=row["notes"],
            enabled=bool(row["enabled"]),
            cookie_fingerprint=row["cookie_fingerprint"],
            cookie_updated_at=row["cookie_updated_at"],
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
        )

    async def _broadcast_account(self, row: dict[str, Any]) -> None:
        await self.broker.publish("account_updated", self._to_public(row).model_dump())
        await self.broker.publish("system_updated", self.get_system_status().model_dump())

    # -- Live Cookie Validation + CRUD ----------------------------------------

    async def _validate_cookie_live(
        self, cookie_header: str, known_vm_id: str | None = None
    ) -> tuple[str | None, str | None]:
        """Validate cookies via /api/auth/check and try discovering vm_id if missing."""
        async with self.limiter.interactive_slot():
            try:
                access_token = await self._run_io(self.client.fetch_access_token, cookie_header)
            except RateLimitError as exc:
                await self.limiter.on_rate_limit(exc.retry_after_sec)
                raise
            vm_id = known_vm_id
            if not vm_id:
                try:
                    info = await self._run_io(self.client.fetch_session_info, cookie_header)
                    vm_id = info.get("vm_id")
                except VmSleepingError:
                    # Cookie is valid even if VM is currently asleep.
                    vm_id = None
                except RateLimitError as rl_exc:
                    await self.limiter.on_rate_limit(rl_exc.retry_after_sec)
                    raise
                except TransientGatewayError:
                    vm_id = None
            return access_token, vm_id

    async def create_account(self, data: AccountCreate) -> AccountPublic:
        parsed = parse_cookies(data.cookies)
        account_id = normalize_slug(data.id) if data.id else self.db.next_available_slug("acc-")
        if self.db.get_account(account_id):
            raise ValueError(f"Account `{account_id}` already exists.")

        vm_id = data.vm_id.strip() if data.vm_id else None
        cached_tokens_enc = None
        init_status = AccountStatus.NEW.value if data.enabled else AccountStatus.DISABLED.value

        if not data.skip_live_check:
            access_token, discovered_vm = await self._validate_cookie_live(
                parsed.cookie_header, vm_id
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

        now = time.time()
        next_check = now + random.uniform(1.0, 5.0) if data.enabled else None
        record = {
            "id": account_id,
            "name": data.name.strip(),
            "notes": data.notes.strip(),
            "enabled": data.enabled,
            "cookies_enc": self.secret_box.encrypt_str(parsed.cookie_header),
            "cookie_fingerprint": parsed.fingerprint,
            "cookie_updated_at": now,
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
            detail=f"cookie_fp={parsed.fingerprint} live_check={not data.skip_live_check}",
        )
        await self._broadcast_account(row)
        return self._to_public(row)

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

    async def update_cookie(self, account_id: str, raw_cookies: str, skip_live_check: bool = False) -> AccountPublic:
        existing = self.db.get_account(account_id)
        if not existing:
            raise AccountNotFoundError(account_id)

        expected_node_id = existing["node_id"]
        parsed = parse_cookies(raw_cookies)
        discovered_vm = None
        access_token = None
        if not skip_live_check:
            access_token, discovered_vm = await self._validate_cookie_live(
                parsed.cookie_header, existing.get("vm_id")
            )

        async with self._runtime(account_id).lock:
            latest = self.db.get_account(account_id)
            if not latest or latest["node_id"] != expected_node_id:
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
                event_type="COOKIE_UPDATED",
                old_status=latest["status"],
                new_status=new_status,
                detail=f"cookie_fp={parsed.fingerprint} live_check={not skip_live_check}",
            )
        await self._broadcast_account(updated)
        return self._to_public(updated)

    async def delete_account(self, account_id: str) -> bool:
        async with self._runtime(account_id).lock:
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
                if "|" in stripped:
                    name_part, cookie_part = stripped.split("|", 1)
                    items.append(BulkImportItem(name=name_part.strip(), cookies=cookie_part.strip()))
                elif "\t" in stripped and stripped.count("\t") == 1:
                    name_part, cookie_part = stripped.split("\t", 1)
                    items.append(BulkImportItem(name=name_part.strip(), cookies=cookie_part.strip()))
                else:
                    items.append(BulkImportItem(cookies=stripped))

        if not items:
            raise ValueError("No valid import items provided.")

        results: list[BulkImportRowResult] = []
        created_count = 0
        failed_count = 0
        total = len(items)
        now = time.time()
        interval = req.wake_interval_sec or self.settings.warden_default_interval_sec

        for idx, item in enumerate(items):
            try:
                parsed = parse_cookies(item.cookies)
                account_id = (
                    normalize_slug(item.id)
                    if item.id
                    else self.db.next_available_slug(req.prefix)
                )
                if self.db.get_account(account_id):
                    raise ValueError(f"Account `{account_id}` already exists.")
                acc_name = (item.name or account_id).strip()
                vm_id = item.vm_id.strip() if item.vm_id else None
                cached_tokens_enc = None
                if req.validate_live:
                    access_token, discovered_vm = await self._validate_cookie_live(
                        parsed.cookie_header, vm_id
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
                    detail=f"cookie_fp={parsed.fingerprint}",
                )
                created_count += 1
                results.append(
                    BulkImportRowResult(
                        index=idx,
                        account_id=row["id"],
                        name=row["name"],
                        ok=True,
                        status=AccountStatus(row["status"]),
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

        if created_count:
            await self.broker.publish("accounts_reloaded", {"created": created_count})
            await self.broker.publish("system_updated", self.get_system_status().model_dump())

        return BulkImportResult(
            created_count=created_count,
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

    async def _resolve_tokens(
        self,
        row: dict[str, Any],
        cookies: str,
        force_refresh: bool = False,
        need_hatch: bool = True,
    ) -> tuple[str, str | None, str | None, bool]:
        """Return (access_token, hatch_token, vm_id, used_cached_access_token)."""
        cached = None if force_refresh else self._load_cached_tokens(row)
        vm_id = row.get("vm_id")
        access_token = cached.get("access_token") if cached else None
        hatch_token = cached.get("hatch_token") if cached else None

        if cached and vm_id and cached.get("vm_id") != vm_id:
            access_token = None
            hatch_token = None

        used_cached_access_token = bool(access_token)
        updated_cache = False
        if not access_token:
            access_token = await self._run_io(self.client.fetch_access_token, cookies)
            used_cached_access_token = False
            updated_cache = True

        if not vm_id:
            info = await self._run_io(self.client.fetch_session_info, cookies)
            vm_id = info["vm_id"]
            self.db.update_account(row["id"], {"vm_id": vm_id})
            updated_cache = True

        if need_hatch and not hatch_token:
            try:
                hatch_token = await self._run_io(
                    self.client.fetch_hatch_token, cookies, access_token, vm_id
                )
            except BearerRejectedError as exc:
                if not used_cached_access_token:
                    raise TransientGatewayError(
                        f"hatch/token rejected freshly issued Bearer token: {exc}"
                    ) from exc
                # Cached Bearer access_token may have been revoked early: verify real cookie once
                self.db.update_account(row["id"], {"cached_tokens_enc": None})
                access_token = await self._run_io(self.client.fetch_access_token, cookies)
                used_cached_access_token = False
                try:
                    hatch_token = await self._run_io(
                        self.client.fetch_hatch_token, cookies, access_token, vm_id
                    )
                except BearerRejectedError as retry_exc:
                    raise TransientGatewayError(
                        f"hatch/token rejected refreshed Bearer token: {retry_exc}"
                    ) from retry_exc
            updated_cache = True

        if updated_cache:
            enc = self.secret_box.encrypt_json(
                {
                    "access_token": access_token,
                    "hatch_token": hatch_token,
                    "vm_id": vm_id,
                    "fetched_at": time.time(),
                }
            )
            self.db.update_account(row["id"], {"cached_tokens_enc": enc})

        return access_token, hatch_token, vm_id, used_cached_access_token

    async def _wake_vm_safe(
        self,
        account_id: str,
        cookies: str,
        vm_id: str,
        access_token: str,
        used_cached_access_token: bool,
        retry_count: int = 0,
    ) -> str:
        """Call wake_vm, refreshing a stale cached Bearer token once before blaming cookie."""
        try:
            await self._run_io(self.client.wake_vm, cookies, access_token, vm_id, retry_count)
            return access_token
        except BearerRejectedError as exc:
            if not used_cached_access_token:
                raise TransientGatewayError(
                    f"wake_vm rejected freshly issued Bearer token: {exc}"
                ) from exc
            self.db.update_account(account_id, {"cached_tokens_enc": None})
            fresh_token = await self._run_io(self.client.fetch_access_token, cookies)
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
                await self._run_io(self.client.wake_vm, cookies, fresh_token, vm_id, retry_count)
            except BearerRejectedError as retry_exc:
                raise TransientGatewayError(
                    f"wake_vm rejected refreshed Bearer token: {retry_exc}"
                ) from retry_exc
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
                    assert vm_id is not None

                    if force_wake:
                        access_token = await self._wake_vm_safe(
                            account_id,
                            cookies,
                            vm_id,
                            access_token,
                            used_cached,
                            retry_count=row["waking_attempts"],
                        )
                        if not hatch_token:
                            access_token, hatch_token, vm_id, used_cached = await self._resolve_tokens(
                                row, cookies, force_refresh=False, need_hatch=True
                            )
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
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_cookie_expired(
                        row, old_status, expected_fp, exc, latency_ms
                    )

                except VmSleepingError as exc:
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
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_rate_limit(
                        row, old_status, expected_fp, exc, latency_ms, cb_permit=cb_permit
                    )

                except TransientGatewayError as exc:
                    latency_ms = int((time.monotonic() - started) * 1000)
                    return await self._handle_transient_error(
                        row, old_status, expected_fp, exc, latency_ms, cb_permit=cb_permit
                    )

                except Exception as exc:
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
