import asyncio
import time

import pytest

from muse_warden.alerts import AlertNotifier
from muse_warden.config import Settings
from muse_warden.crypto import SecretBox, generate_master_key
from muse_warden.db import Database
from muse_warden.models import AccountCreate, AccountStatus, AccountUpdate, BulkImportRequest, CircuitState
from muse_warden.muse_client import (
    BearerRejectedError,
    CookieExpiredError,
    GatewayTimeoutError,
    GatewayWakeNeededError,
    RateLimitError,
    TransientGatewayError,
    VmSleepingError,
)
from muse_warden.runtime import CircuitBreaker, full_jitter_backoff
from muse_warden.scheduler import ProbeScheduler
from muse_warden.service import AccountNotFoundError, MuseAccountService
from muse_warden.sse import EventBroker


class StubClient:
    def __init__(self):
        self.access_token = "at_tok"
        self.vm_id = "vm-abc"
        self.hatch_token = "ht_tok"
        self.probe_behavior = lambda *a, **kw: {"health": {"ok": True}, "identity": {"name": "M"}}
        self.wake_calls = []
        self.send_calls = []

    def fetch_access_token(self, cookies):
        return self.access_token

    def fetch_session_info(self, cookies):
        return {"vm_id": self.vm_id}

    def fetch_hatch_token(self, cookies, access_token, vm_id):
        return self.hatch_token

    def wake_vm(self, cookies, access_token, vm_id, retry_count=0):
        self.wake_calls.append((vm_id, access_token, retry_count))
        return {"ok": True}

    def probe_gateway(self, cookies, vm_id, access_token, hatch_token, fetch_identity=False):
        return self.probe_behavior(cookies, vm_id, access_token, hatch_token, fetch_identity)

    def send_chat_sync(self, cookies, vm_id, node_id, access_token, hatch_token, text, session_id=None, wait_timeout=60.0):
        self.send_calls.append((vm_id, text, session_id))
        return {"seq": 42, "text": f"echo:{text}", "resources": [], "raw": {"seq": 42}}


def _build_service(tmp_path, cb_min=25, client=None):
    key = generate_master_key()
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=key,
        WARDEN_DB_PATH=str(tmp_path / "warden.db"),
        WARDEN_AUTH_MODE="none",
        WARDEN_CB_MIN_ACCOUNTS=cb_min,
        WARDEN_CB_COOLDOWN_SEC=30,
        WARDEN_WAKING_MAX_RETRIES=3,
        WARDEN_WAKING_RETRY_DELAY_SEC=10,
        WARDEN_ERROR_SLOW_RETRY_SEC=3600,
    )
    db = Database(settings.warden_db_path)
    box = SecretBox(key)
    stub = client or StubClient()
    alerts = AlertNotifier()
    broker = EventBroker()
    svc = MuseAccountService(settings, db, box, stub, alerts, broker)
    return svc, stub, db


async def test_waking_3_retries_then_error_with_60m_slow_retry(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="Acc 1", cookies="hatch_sess=s1", vm_id="vm-1", skip_live_check=True)
        )

        def sleeping(*_a, **_kw):
            raise VmSleepingError("sleeping")

        stub.probe_behavior = sleeping

        r1 = await svc.probe_account(acc.id)
        assert r1.status == AccountStatus.WAKING
        assert r1.waking_attempts == 1

        r2 = await svc.probe_account(acc.id)
        assert r2.status == AccountStatus.WAKING
        assert r2.waking_attempts == 2

        r3 = await svc.probe_account(acc.id)
        assert r3.status == AccountStatus.WAKING
        assert r3.waking_attempts == 3

        # 4th attempt sees waking_attempts == 3 -> transitions to ERROR + 60m slow retry
        before = time.time()
        r4 = await svc.probe_account(acc.id)
        assert r4.status == AccountStatus.ERROR
        assert r4.last_error_code == "WAKE_FAILED"
        assert r4.next_check_at is not None
        assert r4.next_check_at - before >= 3000
        assert len(stub.wake_calls) == 3
    finally:
        await svc.shutdown()
        db.close()


async def test_cookie_expired_stops_auto_wake_and_recovers_on_new_cookie(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="Acc Exp", cookies="hatch_sess=old", vm_id="vm-1", skip_live_check=True)
        )

        def expire(*_a, **_kw):
            raise CookieExpiredError("401 expired")

        stub.probe_behavior = expire
        r1 = await svc.probe_account(acc.id)
        assert r1.status == AccountStatus.COOKIE_EXPIRED
        assert r1.next_check_at is None
        assert db.list_due_accounts(time.time() + 999999) == []

        # Update cookie with working probe
        stub.probe_behavior = lambda *_a, **_kw: {"health": {"ok": True}, "identity": None}
        r2 = await svc.update_cookie(acc.id, "hatch_sess=fresh", skip_live_check=False)
        assert r2.status == AccountStatus.NEW
        assert r2.next_check_at is not None
    finally:
        await svc.shutdown()
        db.close()


async def test_adaptive_429_and_circuit_breaker_default_25(tmp_path):
    svc, stub, db = _build_service(tmp_path, cb_min=25)
    try:
        assert svc.settings.warden_cb_min_accounts == 25

        # Bulk import 25 accounts -> auto-slug acc-01 .. acc-25
        lines = "\n".join(f"Muse {i} | hatch_sess=s{i}" for i in range(1, 26))
        bulk = await svc.bulk_import(BulkImportRequest(raw_lines=lines))
        assert bulk.created_count == 25
        assert bulk.results[0].account_id == "acc-01"
        assert bulk.results[-1].account_id == "acc-25"

        # Rate limit drops bg concurrency to 1, then 3 successes restore it
        def rl(*_a, **_kw):
            raise RateLimitError("429", retry_after_sec=0.01)

        stub.probe_behavior = rl
        await svc.probe_account("acc-01")
        assert svc.limiter.current_limit == 1

        stub.probe_behavior = lambda *_a, **_kw: {"health": {"ok": True}, "identity": None}
        await svc.probe_account("acc-01")
        await svc.probe_account("acc-01")
        await svc.probe_account("acc-01")
        assert svc.limiter.current_limit == 3

        # 25 distinct accounts failing transient errors -> Circuit Breaker DEGRADED
        stub.probe_behavior = lambda *_a, **_kw: (_ for _ in ()).throw(
            TransientGatewayError("502 upstream down")
        )
        for i in range(1, 26):
            await svc.probe_account(f"acc-{i:02d}")
        assert svc.circuit.state == CircuitState.DEGRADED
        assert svc.circuit.allow_probe(time.time()) is False

        # After cooldown -> HALF_OPEN -> designated permit probe restores NORMAL
        future = (svc.circuit.cooldown_until or time.time()) + 1
        allowed, permit = svc.circuit.acquire_probe_permit(future)
        assert allowed is True and permit is not None
        assert svc.circuit.state == CircuitState.HALF_OPEN
        stub.probe_behavior = lambda *_a, **_kw: {"health": {"ok": True}, "identity": None}
        await svc.probe_account("acc-01", cb_permit=permit)
        assert svc.circuit.state == CircuitState.NORMAL
    finally:
        await svc.shutdown()
        db.close()


async def test_per_account_lock_and_phase2_send_message_contract(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="Chat Acc", cookies="hatch_sess=s1", vm_id="vm-chat", skip_live_check=True)
        )
        events = []

        async def on_ev(ev):
            events.append(ev)

        reply = await svc.send_message(acc.id, "hello", session_id="th-1", on_event=on_ev)
        assert reply.text == "echo:hello"
        assert reply.seq == 42
        assert len(events) == 1
        assert stub.send_calls == [("vm-chat", "hello", "th-1")]
    finally:
        await svc.shutdown()
        db.close()


def test_full_jitter_backoff_never_overflows_on_huge_attempts():
    val1 = full_jitter_backoff(1025)
    val2 = full_jitter_backoff(100000)
    assert 5.0 <= val1 <= 1800.0
    assert 5.0 <= val2 <= 1800.0


async def test_half_open_permit_released_on_waking_and_unrelated_probe_cannot_steal(tmp_path):
    svc, stub, db = _build_service(tmp_path, cb_min=1)
    sched = ProbeScheduler(svc)
    try:
        acc1 = await svc.create_account(
            AccountCreate(name="Acc 1", cookies="hatch_sess=s1", vm_id="vm-1", skip_live_check=True)
        )
        acc2 = await svc.create_account(
            AccountCreate(name="Acc 2", cookies="hatch_sess=s2", vm_id="vm-2", skip_live_check=True)
        )
        # Trip breaker to DEGRADED then advance cooldown
        svc.circuit.record_outcome(acc1.id, True, now=100.0)
        assert svc.circuit.state == CircuitState.DEGRADED
        svc.circuit.cooldown_until = time.time() - 1.0

        # Make acc1 due now and returning VmSleepingError -> transitions to WAKING
        db.update_account(acc1.id, {"next_check_at": time.time() - 1.0})
        db.update_account(acc2.id, {"next_check_at": time.time() + 9999.0})
        stub.probe_behavior = lambda *_a, **_kw: (_ for _ in ()).throw(VmSleepingError("sleeping"))

        dispatched = await sched.run_once()
        assert dispatched == 1
        assert svc.circuit.state == CircuitState.HALF_OPEN
        # Wait for background probe task to finish
        await asyncio.sleep(0.05)

        # Permit must have been released without forcing DEGRADED again
        assert svc.circuit.state == CircuitState.HALF_OPEN
        # Between ticks (_half_open_permit is None), an unrelated probe (permit_id=None)
        # MUST STILL NOT be able to close or flip HALF_OPEN
        svc.circuit.record_outcome(acc2.id, False, permit_id=None)
        assert svc.circuit.state == CircuitState.HALF_OPEN

        allowed, next_permit = svc.circuit.acquire_probe_permit(time.time())
        assert allowed is True and next_permit is not None

        # Unrelated probe while permit is held also cannot steal or resolve HALF_OPEN
        svc.circuit.record_outcome(acc2.id, False, permit_id=None)
        assert svc.circuit.state == CircuitState.HALF_OPEN

        # Designated permit holder resolves HALF_OPEN -> NORMAL
        svc.circuit.record_outcome(acc2.id, False, permit_id=next_permit)
        assert svc.circuit.state == CircuitState.NORMAL
    finally:
        await sched.stop()
        await svc.shutdown()
        db.close()


async def test_stale_probe_cannot_clobber_rotated_cookie_or_crash_on_delete(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="RotateAcc", cookies="hatch_sess=old_cookie", vm_id="vm-1", skip_live_check=True)
        )
        old_fp = acc.cookie_fingerprint

        # Rotate cookie -> fingerprint changes
        rotated = await svc.update_cookie(acc.id, "hatch_sess=brand_new_cookie", skip_live_check=True)
        assert rotated.cookie_fingerprint != old_fp

        # Simulate stale probe finishing with old_fp trying to mark COOKIE_EXPIRED
        stale_row = db.get_account(acc.id)
        assert stale_row is not None
        res = await svc._handle_cookie_expired(
            stale_row, "NEW", old_fp, CookieExpiredError("old expired"), 10
        )
        assert res.status == AccountStatus.NEW
        assert res.cookie_fingerprint == rotated.cookie_fingerprint

        # Deleting account before _commit_probe_update does not crash
        assert await svc.delete_account(acc.id) is True
        res_del = await svc._handle_cookie_expired(
            stale_row, "NEW", rotated.cookie_fingerprint, CookieExpiredError("deleted"), 10
        )
        assert res_del.id == acc.id
    finally:
        await svc.shutdown()
        db.close()


async def test_cached_bearer_401_refreshes_once_before_blaming_cookie(tmp_path):
    class StaleBearerClient(StubClient):
        def __init__(self):
            super().__init__()
            self.hatch_calls = 0
            self.wake_calls_detail = []
            self.auth_checks = 0

        def fetch_access_token(self, cookies):
            self.auth_checks += 1
            return f"fresh_at_{self.auth_checks}"

        def fetch_hatch_token(self, cookies, access_token, vm_id):
            self.hatch_calls += 1
            if access_token == "stale_at":
                raise BearerRejectedError("401 stale bearer")
            return "fresh_ht"

        def wake_vm(self, cookies, access_token, vm_id, retry_count=0):
            self.wake_calls_detail.append(access_token)
            if access_token == "stale_at":
                raise BearerRejectedError("401 stale bearer")
            return {"ok": True}

    client = StaleBearerClient()
    svc, _, db = _build_service(tmp_path, client=client)
    try:
        acc = await svc.create_account(
            AccountCreate(name="BearerAcc", cookies="hatch_sess=valid", vm_id="vm-1", skip_live_check=True)
        )
        # Seed expired cached access_token
        enc = svc.secret_box.encrypt_json(
            {"access_token": "stale_at", "hatch_token": None, "vm_id": "vm-1", "fetched_at": time.time()}
        )
        db.update_account(acc.id, {"cached_tokens_enc": enc})

        # Probe encounters 401 on hatch/token -> refreshes via auth/check and succeeds ALIVE
        res = await svc.probe_account(acc.id)
        assert res.status == AccountStatus.ALIVE
        assert client.auth_checks == 1
        assert client.hatch_calls == 2

        # Seed stale_at again and test wake_vm 401 -> refreshes and wakes cleanly
        db.update_account(acc.id, {"cached_tokens_enc": enc})
        res2 = await svc.wake_account(acc.id)
        assert res2.status == AccountStatus.ALIVE
        assert client.wake_calls_detail == ["stale_at", "fresh_at_2"]
    finally:
        await svc.shutdown()
        db.close()


async def test_gateway_timeout_verifies_session_before_waking(tmp_path):
    class TimeoutCheckClient(StubClient):
        def __init__(self):
            super().__init__()
            self.session_behavior = lambda: {"vm_id": "vm-abc"}

        def fetch_session_info(self, cookies):
            return self.session_behavior()

    client = TimeoutCheckClient()
    svc, _, db = _build_service(tmp_path, client=client)
    try:
        acc = await svc.create_account(
            AccountCreate(name="TimeoutAcc", cookies="hatch_sess=s1", vm_id="vm-abc", skip_live_check=True)
        )
        client.probe_behavior = lambda *_a, **_kw: (_ for _ in ()).throw(
            GatewayTimeoutError("ws timeout")
        )

        # Case 1: /api/session returns 503 -> transient outage, NO wake_vm call
        client.session_behavior = lambda: (_ for _ in ()).throw(TransientGatewayError("session 503"))
        r1 = await svc.probe_account(acc.id)
        assert r1.last_error_code == "TRANSIENT_ERROR"
        assert client.wake_calls == []

        # Case 2: /api/session confirms unavailable -> VmSleepingError -> wake_vm IS called
        client.session_behavior = lambda: (_ for _ in ()).throw(VmSleepingError("unavailable"))
        r2 = await svc.probe_account(acc.id)
        assert r2.status == AccountStatus.WAKING
        assert len(client.wake_calls) == 1
    finally:
        await svc.shutdown()
        db.close()


async def test_bulk_import_stops_early_on_429_and_drops_limiter(tmp_path):
    class Bulk429Client(StubClient):
        def __init__(self):
            super().__init__()
            self.auth_calls = 0

        def fetch_access_token(self, cookies):
            self.auth_calls += 1
            if self.auth_calls >= 2:
                raise RateLimitError("429 too many requests", retry_after_sec=30.0)
            return "at_ok"

    client = Bulk429Client()
    svc, _, db = _build_service(tmp_path, client=client)
    try:
        lines = "\n".join(f"Bulk {i} | hatch_sess=s{i}" for i in range(1, 5))
        res = await svc.bulk_import(BulkImportRequest(raw_lines=lines, validate_live=True))
        assert res.created_count == 1
        assert res.failed_count == 3
        assert client.auth_calls == 2  # rows 3 and 4 were skipped without calling muse.ai
        assert svc.limiter.current_limit == 1
        assert "429" in (res.results[1].error or "")
        assert "Skipped" in (res.results[2].error or "")
    finally:
        await svc.shutdown()
        db.close()


async def test_probe_cooldown_does_not_hold_account_lock_and_delete_recreate_is_safe(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="LockAcc", cookies="hatch_sess=s1", vm_id="vm-1", skip_live_check=True)
        )
        # Put limiter into a long 429 cooldown
        await svc.limiter.on_rate_limit(retry_after_sec=60.0)
        bg_task = asyncio.create_task(svc.probe_account(acc.id, interactive=False))
        await asyncio.sleep(0.02)

        # update_account must NOT block on the queued probe waiting in limiter cooldown
        updated = await asyncio.wait_for(
            svc.update_account(acc.id, AccountUpdate(name="Renamed Fast")),
            timeout=0.5,
        )
        assert updated.name == "Renamed Fast"
        bg_task.cancel()
        try:
            await bg_task
        except BaseException:
            pass

        # Simulate delete + recreate with the same ID mid-validation in update_cookie
        orig_validate = svc._validate_cookie_live

        async def delete_and_recreate_during_validate(cookie_header, known_vm_id=None):
            await svc.delete_account(acc.id)
            await svc.create_account(
                AccountCreate(
                    id=acc.id,
                    name="Replacement Acc",
                    cookies="hatch_sess=replacement_secret",
                    vm_id="vm-new",
                    skip_live_check=True,
                )
            )
            return "tok_old", "vm-1"

        svc._validate_cookie_live = delete_and_recreate_during_validate  # type: ignore[method-assign]
        try:
            with pytest.raises(AccountNotFoundError):
                await svc.update_cookie(acc.id, "hatch_sess=stale_rotation", skip_live_check=False)
        finally:
            svc._validate_cookie_live = orig_validate  # type: ignore[method-assign]

        # Replacement account still holds its own replacement_secret cookie
        row = db.get_account(acc.id)
        assert row is not None
        assert row["name"] == "Replacement Acc"
        assert "replacement_secret" in svc.secret_box.decrypt_str(row["cookies_enc"])
    finally:
        await svc.shutdown()
        db.close()


async def test_fresh_bearer_rejected_is_transient_not_cookie_expired(tmp_path):
    class AlwaysRejectHatchClient(StubClient):
        def fetch_hatch_token(self, cookies, access_token, vm_id):
            raise BearerRejectedError("403 hatch glitch")

    svc, _, db = _build_service(tmp_path, client=AlwaysRejectHatchClient())
    try:
        acc = await svc.create_account(
            AccountCreate(name="GlitchAcc", cookies="hatch_sess=valid_cookie", vm_id="vm-1", skip_live_check=True)
        )
        res = await svc.probe_account(acc.id)
        assert res.status != AccountStatus.COOKIE_EXPIRED
        assert res.last_error_code == "TRANSIENT_ERROR"
        assert res.next_check_at is not None
    finally:
        await svc.shutdown()
        db.close()


async def test_scheduler_dispatches_probes_without_blocking_on_slow_alert_retry(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    sched = ProbeScheduler(svc)
    try:
        svc.alerts.webhook_url = "https://example.invalid/hook"
        acc = await svc.create_account(
            AccountCreate(name="SchedAcc", cookies="hatch_sess=s1", vm_id="vm-1", skip_live_check=True)
        )
        db.update_account(acc.id, {"next_check_at": time.time() - 1.0})

        started_alert = asyncio.Event()

        async def slow_alerts():
            started_alert.set()
            await asyncio.sleep(5.0)
            return 0

        svc.process_pending_alerts = slow_alerts  # type: ignore[method-assign]
        t0 = time.monotonic()
        dispatched = await asyncio.wait_for(sched.run_once(), timeout=0.5)
        elapsed = time.monotonic() - t0
        assert dispatched == 1
        assert elapsed < 0.3
    finally:
        await sched.stop()
        await svc.shutdown()
        db.close()


async def test_ws_502_wake_needed_triggers_wake_and_feeds_cb_after_3_failures(tmp_path):
    svc, stub, db = _build_service(tmp_path, cb_min=1)
    try:
        acc = await svc.create_account(
            AccountCreate(name="Ws502Acc", cookies="hatch_sess=s1", vm_id="vm-502", skip_live_check=True)
        )
        stub.probe_behavior = lambda *_a, **_kw: (_ for _ in ()).throw(
            GatewayWakeNeededError("Refused WebSocket upgrade: 502")
        )

        # Probes 1..3 trigger wake_vm and enter WAKING
        for expected_attempt in (1, 2, 3):
            res = await svc.probe_account(acc.id)
            assert res.status == AccountStatus.WAKING
            assert res.waking_attempts == expected_attempt
        assert len(stub.wake_calls) == 3

        # Attempt 4 sees max retries reached -> ERROR + trips cb_min=1 breaker to DEGRADED
        res4 = await svc.probe_account(acc.id)
        assert res4.status == AccountStatus.ERROR
        assert svc.circuit.state == CircuitState.DEGRADED
    finally:
        await svc.shutdown()
        db.close()


async def test_send_message_auto_wakes_on_ws_502_across_boot_rounds(tmp_path, monkeypatch):
    class WakingChatClient(StubClient):
        def __init__(self):
            super().__init__()
            self.attempts = 0

        def send_chat_sync(self, cookies, vm_id, node_id, access_token, hatch_token, text, session_id=None, wait_timeout=60.0):
            self.attempts += 1
            if self.attempts <= 2:
                raise GatewayWakeNeededError("Refused WebSocket upgrade: 502")
            return super().send_chat_sync(cookies, vm_id, node_id, access_token, hatch_token, text, session_id, wait_timeout)

    async def fast_sleep(_secs):
        return None

    monkeypatch.setattr(asyncio, "sleep", fast_sleep)
    client = WakingChatClient()
    svc, _, db = _build_service(tmp_path, client=client)
    try:
        acc = await svc.create_account(
            AccountCreate(name="ChatWake", cookies="hatch_sess=s1", vm_id="vm-cw", skip_live_check=True)
        )
        reply = await svc.send_message(acc.id, "ping")
        assert reply.text == "echo:ping"
        assert len(client.wake_calls) == 1
        assert client.attempts == 3
    finally:
        await svc.shutdown()
        db.close()


async def test_send_message_slow_boot_ladder_covers_60s_and_raises_after_exhaustion(tmp_path, monkeypatch):
    class SlowOrDeadWakeClient(StubClient):
        def __init__(self, fail_attempts: int):
            super().__init__()
            self.fail_attempts = fail_attempts
            self.attempts = 0

        def send_chat_sync(self, cookies, vm_id, node_id, access_token, hatch_token, text, session_id=None, wait_timeout=60.0):
            self.attempts += 1
            if self.attempts <= self.fail_attempts:
                raise GatewayWakeNeededError("Refused WebSocket upgrade: 502")
            return super().send_chat_sync(cookies, vm_id, node_id, access_token, hatch_token, text, session_id, wait_timeout)

    recorded_sleeps: list[float] = []

    async def record_sleep(secs: float):
        recorded_sleeps.append(secs)

    monkeypatch.setattr(asyncio, "sleep", record_sleep)

    # Case A: slow boot succeeds on attempt 7 (after all 6 wait steps totaling 60s)
    client_slow = SlowOrDeadWakeClient(fail_attempts=6)
    svc_slow, _, db_slow = _build_service(tmp_path / "slow", client=client_slow)
    try:
        acc_slow = await svc_slow.create_account(
            AccountCreate(name="SlowWake", cookies="hatch_sess=s1", vm_id="vm-slow", skip_live_check=True)
        )
        reply = await svc_slow.send_message(acc_slow.id, "slow ping")
        assert reply.text == "echo:slow ping"
        assert recorded_sleeps == [3.0, 4.0, 6.0, 10.0, 15.0, 22.0]
        assert sum(recorded_sleeps) == 60.0
        assert len(client_slow.wake_calls) == 1
        assert client_slow.attempts == 7
    finally:
        await svc_slow.shutdown()
        db_slow.close()

    # Case B: never wakes -> raises GatewayWakeNeededError after exhausting 60s ladder (7 attempts)
    recorded_sleeps.clear()
    client_dead = SlowOrDeadWakeClient(fail_attempts=99)
    svc_dead, _, db_dead = _build_service(tmp_path / "dead", client=client_dead)
    try:
        acc_dead = await svc_dead.create_account(
            AccountCreate(name="DeadWake", cookies="hatch_sess=s1", vm_id="vm-dead", skip_live_check=True)
        )
        with pytest.raises(GatewayWakeNeededError):
            await svc_dead.send_message(acc_dead.id, "dead ping")
        assert recorded_sleeps == [3.0, 4.0, 6.0, 10.0, 15.0, 22.0]
        assert sum(recorded_sleeps) == 60.0
        assert len(client_dead.wake_calls) == 1
        assert client_dead.attempts == 7
    finally:
        await svc_dead.shutdown()
        db_dead.close()
