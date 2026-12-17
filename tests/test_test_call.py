import asyncio
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from muse_cli.gateway import GatewayError

from muse_warden.alerts import AlertNotifier
from muse_warden.api import create_app
from muse_warden.config import Settings
from muse_warden.crypto import SecretBox, generate_master_key
from muse_warden.db import Database
from muse_warden.models import AccountCreate, AccountStatus
from muse_warden.models import TestCallState as _TestCallState
from muse_warden.muse_client import (
    GatewayUpgradeAuthError,
    GatewayWakeNeededError,
    RateLimitError,
    SessionStartUnknownError,
    TransientGatewayError,
    VoiceCallCancelledError,
    VoiceJoinRejectedError,
)
from muse_warden.service import MuseAccountService
from muse_warden.sse import EventBroker
from muse_warden.voice_protocol import VoiceProtocolError, mint_server_identity


def _sample_offer_sdp(opus_pt: int = 111) -> str:
    ident = mint_server_identity()
    return "\r\n".join(
        [
            "v=0",
            "o=- 1 2 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0",
            f"m=audio 9 UDP/TLS/RTP/SAVPF {opus_pt} 103",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:cufrag12",
            "a=ice-pwd:clientsecreticepassword1234",
            f"a=fingerprint:sha-256 {ident['fingerprint']}",
            "a=setup:actpass",
            "a=mid:0",
            "a=sendrecv",
            "a=rtcp-mux",
            f"a=rtpmap:{opus_pt} opus/48000/2",
            "a=ssrc:3480338273 cname:browser",
        ]
    ) + "\r\n"


class _FakeHeldGw:
    def __init__(self) -> None:
        self.closed = False
        self.pings = 0

    def close(self) -> None:
        self.closed = True


class _StubVoiceClient:
    def __init__(self) -> None:
        self.cap_calls: list[str] = []
        self.join_calls: list[dict] = []
        self.ping_calls: list[bool] = []
        self.end_held_calls: list[dict] = []
        self.end_fresh_calls: list[dict] = []
        self.del_held_calls: list[str] = []
        self.del_fresh_calls: list[str] = []

        self.ping_result = True
        self.end_held_error: Exception | None = None
        self.end_fresh_error: Exception | None = None
        self.del_held_result: bool | Exception = True
        self.del_fresh_result: bool | Exception = True
        self.join_error: Exception | None = None
        self.fail_after_before_join = False
        self.held_gws: list[_FakeHeldGw] = []

    def fetch_access_token(self, cookies, timeout=None):
        return "at_voice"

    def fetch_session_info(self, cookies, timeout=None):
        return {"vm_id": "vm-voice"}

    def fetch_hatch_token(self, cookies, access_token, vm_id, timeout=None):
        return "ht_voice"

    def wake_vm(self, cookies, access_token, vm_id, retry_count=0, timeout=None):
        return {"ok": True}

    def fetch_voice_capabilities_sync(self, cookies, vm_id, access_token, hatch_token, timeout=None):
        self.cap_calls.append(vm_id)
        return {
            "cosmos_enabled": True,
            "endpoint": {
                "host": "meta-ai-realtime.facebook.com",
                "port": 3478,
                "vip_type": "META_AI",
                "ip4": "57.145.11.131",
                "ip6": None,
                "enable_media_to_cosmos": True,
            },
            "active_voice": {"voice_id": "v1", "voice_name": "Tenacious Mooring", "source": "stored"},
        }

    def open_and_join_voice_call_sync(
        self,
        cookies,
        vm_id,
        access_token,
        hatch_token,
        *,
        offer_info,
        remote_call_id,
        client_session_id,
        isolated_session=True,
        transport_mode="udp+tcp",
        should_cancel=None,
        on_side_session_created=None,
        on_before_join=None,
        timeout=None,
    ):
        self.join_calls.append(
            {
                "vm_id": vm_id,
                "remote_call_id": remote_call_id,
                "client_session_id": client_session_id,
                "isolated_session": isolated_session,
                "transport_mode": transport_mode,
            }
        )
        if should_cancel and should_cancel():
            raise VoiceCallCancelledError("cancelled")
        if isinstance(self.join_error, SessionStartUnknownError):
            raise self.join_error
        sid = "side-voice-1" if isolated_session else None
        if sid and on_side_session_created and not on_side_session_created(sid):
            raise VoiceCallCancelledError("side-session callback rejected")
        if self.join_error is not None and not self.fail_after_before_join:
            raise self.join_error
        if should_cancel and should_cancel():
            raise VoiceCallCancelledError("cancelled before join")
        if on_before_join and not on_before_join():
            raise VoiceCallCancelledError("before-join callback rejected")
        if self.join_error is not None and self.fail_after_before_join:
            raise self.join_error

        gw = _FakeHeldGw()
        self.held_gws.append(gw)
        return {
            "gw": gw,
            "answer_sdp": "v=0\r\no=- 0 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 3478 UDP/TLS/RTP/SAVPF 111\r\n",
            "muse_session_id": sid,
            "endpoint": {
                "host": "meta-ai-realtime.facebook.com",
                "port": 3478,
                "vip_type": "META_AI",
                "ip4": "57.145.11.131",
                "ip6": None,
            },
            "active_voice": {"voice_id": "v1", "voice_name": "Tenacious Mooring"},
            "started_at": time.time(),
            "reply_meta": {"header_status": 200, "vip_ip4": "57.145.19.131", "vip_ip6": None},
        }

    def ping_voice_gateway_sync(self, gw, timeout=5.0):
        gw.pings += 1
        self.ping_calls.append(self.ping_result)
        return self.ping_result

    def end_voice_call_on_gw_sync(
        self, gw, *, remote_call_id, client_session_id, started_at, ended_at, thread_id=None, timeout=10.0
    ):
        self.end_held_calls.append(
            {"remote_call_id": remote_call_id, "thread_id": thread_id, "gw_closed": gw.closed}
        )
        if self.end_held_error is not None:
            raise self.end_held_error
        return True

    def end_voice_call_fresh_sync(
        self, cookies, vm_id, access_token, hatch_token, *, remote_call_id, client_session_id, started_at, ended_at, thread_id=None, timeout=None
    ):
        self.end_fresh_calls.append({"remote_call_id": remote_call_id, "thread_id": thread_id})
        if self.end_fresh_error is not None:
            raise self.end_fresh_error
        return True

    def delete_voice_session_on_gw_sync(self, gw, session_id, timeout=10.0):
        self.del_held_calls.append(session_id)
        if isinstance(self.del_held_result, Exception):
            raise self.del_held_result
        return bool(self.del_held_result)

    def delete_voice_session_fresh_sync(self, cookies, vm_id, access_token, hatch_token, session_id, timeout=None):
        self.del_fresh_calls.append(session_id)
        if isinstance(self.del_fresh_result, Exception):
            raise self.del_fresh_result
        return bool(self.del_fresh_result)


def _make_settings(tmp_path, **overrides) -> Settings:
    return Settings(
        warden_master_key=generate_master_key(),
        warden_db_path=str(tmp_path / "warden.db"),
        warden_auth_mode="none",
        warden_test_call_max_concurrent=overrides.pop("warden_test_call_max_concurrent", 2),
        warden_test_call_heartbeat_ttl_sec=overrides.pop("warden_test_call_heartbeat_ttl_sec", 60),
        **overrides,
    )


def _seed_alive_account(service: MuseAccountService, acc_id: str = "acc-v1") -> None:
    asyncio.run(
        service.create_account(
            AccountCreate(
                id=acc_id,
                name=f"Voice {acc_id}",
                cookies="hatch_sess=test_cookie_value",
                vm_id=f"vm-{acc_id}",
                skip_live_check=True,
            )
        )
    )
    service.db.update_account(acc_id, {"status": AccountStatus.ALIVE.value})


def test_test_call_lifecycle_keepalive_nonblocking_teardown_and_security(tmp_path):
    cfg = _make_settings(tmp_path)
    stub = _StubVoiceClient()
    app = create_app(cfg, client_override=stub, enable_scheduler=False)

    with TestClient(app) as tc:
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-1")
        _seed_alive_account(svc, "acc-2")
        svc.db.update_account("acc-2", {"status": AccountStatus.SLEEPING.value})

        # Capabilities check + non-ALIVE 409
        r_cap = tc.get("/api/test-call/accounts/acc-1/capabilities")
        assert r_cap.status_code == 200
        assert r_cap.headers["cache-control"] == "no-store"
        assert r_cap.json()["cosmos_enabled"] is True
        assert r_cap.json()["active_voice"]["voice_name"] == "Tenacious Mooring"

        r_sleep = tc.get("/api/test-call/accounts/acc-2/capabilities")
        assert r_sleep.status_code == 409

        # Sanitized 422 on invalid payload
        r_bad = tc.post("/api/test-call", json={"account_id": "acc-1"})
        assert r_bad.status_code == 422
        assert r_bad.headers["cache-control"] == "no-store"
        assert r_bad.json() == {"detail": "Invalid test session request."}

        # Start call -> held GW open, private key never leaked
        r_start = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-1",
                "client_call_key": "key-call-0001",
                "offer_sdp": _sample_offer_sdp(),
                "isolated_session": True,
                "transport_mode": "udp+tcp",
            },
        )
        assert r_start.status_code == 201
        assert r_start.headers["cache-control"] == "no-store"
        body = r_start.json()
        call_id = body["call_id"]
        assert body["muse_session_id"] == "side-voice-1"
        assert body["opus_pt"] == 111
        assert body["opus_pt_matches_cosmos"] is True
        assert "BEGIN PRIVATE KEY" not in json.dumps(body)
        assert len(stub.held_gws) == 1
        assert stub.held_gws[0].closed is False

        # Heartbeat: simulate >=45s elapsed since last_ping_at -> triggers ping -> dead GW detected
        svc._active_voice_gws[call_id].last_ping_at -= 50.0
        stub.ping_result = False
        r_hb = tc.post(f"/api/test-call/{call_id}/heartbeat")
        assert r_hb.status_code == 200
        assert r_hb.json()["gateway_alive"] is False
        assert stub.held_gws[0].pings == 1

        # Hold AccountRuntime.lock to prove fast held-GW teardown is NON-BLOCKING!
        async def _end_while_account_locked():
            async with svc._runtime("acc-1").lock:
                return await asyncio.wait_for(svc.end_test_call(call_id), timeout=2.0)

        end_res = asyncio.run(_end_while_account_locked())
        assert end_res.deleted is True
        assert end_res.state == "deleted"
        assert stub.held_gws[0].closed is True
        assert len(stub.end_held_calls) == 1
        assert stub.end_held_calls[0]["thread_id"] == "side-voice-1"
        assert stub.del_held_calls == ["side-voice-1"]
        assert stub.end_fresh_calls == []
        assert svc.db.get_test_voice_call(call_id) is None


def test_test_call_concurrency_idempotency_and_delete_guard(tmp_path):
    cfg = _make_settings(tmp_path, warden_test_call_max_concurrent=1)
    stub = _StubVoiceClient()
    app = create_app(cfg, client_override=stub, enable_scheduler=False)

    with TestClient(app) as tc:
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-1")
        _seed_alive_account(svc, "acc-2")

        r1 = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-1",
                "client_call_key": "idem-key-1111",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r1.status_code == 201
        cid1 = r1.json()["call_id"]

        # Duplicate client_call_key -> 409
        r_dup = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-1",
                "client_call_key": "idem-key-1111",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_dup.status_code == 409

        # Same account busy -> 409
        r_busy = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-1",
                "client_call_key": "idem-key-2222",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_busy.status_code == 409

        # Global capacity full (max_concurrent=1) -> 409 for acc-2
        r_cap_full = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-2",
                "client_call_key": "idem-key-3333",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_cap_full.status_code == 409

        # Account delete blocked while call active -> 409
        r_del_acc = tc.delete("/api/accounts/acc-1")
        assert r_del_acc.status_code == 409

        # Clean end unlocks acc-1 and capacity
        r_end = tc.post(f"/api/test-call/{cid1}/end")
        assert r_end.status_code == 200
        assert r_end.json()["deleted"] is True


def test_test_call_durable_recovery_404_idempotency_and_sweep(tmp_path):
    cfg = _make_settings(tmp_path)
    stub = _StubVoiceClient()
    db = Database(cfg.warden_db_path)
    svc = MuseAccountService(
        settings=cfg,
        db=db,
        secret_box=SecretBox(cfg.warden_master_key),
        client=stub,
        alerts=AlertNotifier(),
        broker=EventBroker(),
    )
    _seed_alive_account(svc, "acc-1")

    # 1. Start call, simulate crash/restart (active + join_sent=1 -> startup recovery -> ending_call)
    start_res = asyncio.run(
        svc.start_test_call(
            type("Req", (), {
                "account_id": "acc-1",
                "client_call_key": "crash-key-1111",
                "offer_sdp": _sample_offer_sdp(),
                "isolated_session": True,
                "transport_mode": "udp+tcp",
            })()
        )
    )
    cid = start_res.call_id
    svc._active_voice_gws.clear()  # simulate lost RAM socket across process restart

    rec = svc.startup_recover_test_calls()
    assert rec["recovered_ending_call"] == 1
    row = db.get_test_voice_call(cid)
    assert row is not None and row["state"] == _TestCallState.ENDING_CALL.value

    # Transient failure during delete_session leaves row in deleting_session for sweep
    stub.del_fresh_result = TransientGatewayError("503 busy")
    cleaned_0 = asyncio.run(svc.sweep_test_voice_calls(now=time.time() + 1.0))
    assert cleaned_0 == 0
    assert stub.end_fresh_calls and stub.end_fresh_calls[-1]["thread_id"] == "side-voice-1"
    row_mid = db.get_test_voice_call(cid)
    assert row_mid is not None and row_mid["state"] == _TestCallState.DELETING_SESSION.value

    # Next sweep succeeds when fresh delete succeeds
    stub.del_fresh_result = True
    cleaned_1 = asyncio.run(svc.sweep_test_voice_calls(now=time.time() + 120.0))
    assert cleaned_1 == 1
    assert db.get_test_voice_call(cid) is None
    db.close()


def test_muse_client_voice_404_idempotency_and_gateway_errors():
    from muse_warden.muse_client import MuseClient

    client = MuseClient()

    class _GwCallNotFound:
        def call_json(self, method, **_kw):
            raise GatewayError(404, json.dumps({"error": {"code": "call_not_found", "message": "call not found"}}))

    assert (
        client.end_voice_call_on_gw_sync(
            _GwCallNotFound(),
            remote_call_id="c1",
            client_session_id="s1",
            started_at=1000.0,
            ended_at=1005.0,
        )
        is True
    )

    class _GwSessionNotFound:
        def call_json(self, method, **_kw):
            raise GatewayError(404, json.dumps({"error": {"code": "not_found", "message": "not found"}}))

    assert client.delete_voice_session_on_gw_sync(_GwSessionNotFound(), "side-1") is True

    # Bare 404 or generic unknown route 404 MUST NOT be treated as confirmed call hangup!
    class _GwBare404:
        def call_json(self, method, **_kw):
            raise GatewayError(404, "")

    with pytest.raises(TransientGatewayError):
        client.end_voice_call_on_gw_sync(
            _GwBare404(),
            remote_call_id="c1",
            client_session_id="s1",
            started_at=1000.0,
            ended_at=1005.0,
        )

    class _GwGenericNotFound:
        def call_json(self, method, **_kw):
            raise GatewayError(404, json.dumps({"error": {"code": "not_found", "message": "route missing"}}))

    with pytest.raises(TransientGatewayError):
        client.end_voice_call_on_gw_sync(
            _GwGenericNotFound(),
            remote_call_id="c1",
            client_session_id="s1",
            started_at=1000.0,
            ended_at=1005.0,
        )

    class _GwConflict:
        def call_json(self, method, **_kw):
            raise GatewayError(409, json.dumps({"error": {"code": "conflict"}}))

    assert client.delete_voice_session_on_gw_sync(_GwConflict(), "side-1") is False


def test_test_call_ui_smoke(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, client_override=_StubVoiceClient(), enable_scheduler=False)
    with TestClient(app) as tc:
        ui = tc.get("/")
        assert ui.status_code == 200
        assert "/static/styles.css?v=13" in ui.text
        assert "/static/app.js?v=13" in ui.text
        assert "Test Call" in ui.text
        assert 'x-show="callState.open"' in ui.text
        assert "openTestCall(acc)" in ui.text
        assert "x-html" not in ui.text

        js_res = tc.get("/static/app.js")
        assert js_res.status_code == 200
        assert "ownedByThisAttempt" in js_res.text


def test_test_call_setup_cancellation_prevents_orphan_join(tmp_path):
    cfg = _make_settings(tmp_path)
    stub = _StubVoiceClient()

    session_started = threading.Event()
    release_setup = threading.Event()
    join_dispatched: list[bool] = []

    class _SlowSetupClient(_StubVoiceClient):
        def open_and_join_voice_call_sync(self, *args, should_cancel=None, on_side_session_created=None, on_before_join=None, **kwargs):
            sid = "side-slow-1"
            assert on_side_session_created is not None and on_side_session_created(sid) is True
            session_started.set()
            release_setup.wait(timeout=5.0)
            if should_cancel and should_cancel():
                raise VoiceCallCancelledError("cancelled while waiting")
            if on_before_join and not on_before_join():
                raise VoiceCallCancelledError("before_join rejected")
            join_dispatched.append(True)
            return super().open_and_join_voice_call_sync(
                *args,
                should_cancel=should_cancel,
                on_side_session_created=None,
                on_before_join=None,
                **kwargs,
            )

    slow_stub = _SlowSetupClient()
    app = create_app(cfg, client_override=slow_stub, enable_scheduler=False)

    with TestClient(app):
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-race")

        async def _run() -> None:
            req = type("Req", (), {
                "account_id": "acc-race",
                "client_call_key": "race-key-1111",
                "offer_sdp": _sample_offer_sdp(),
                "isolated_session": True,
                "transport_mode": "udp+tcp",
            })()
            start_task = asyncio.create_task(svc.start_test_call(req))
            while not session_started.is_set():
                await asyncio.sleep(0.02)
            found = svc.db.get_test_voice_call_by_account_and_key("acc-race", "race-key-1111")
            assert found is not None
            end_task = asyncio.create_task(svc.end_test_call(found["call_id"]))
            await asyncio.sleep(0.05)
            release_setup.set()
            with pytest.raises(Exception):
                await start_task
            end_res = await end_task
            assert end_res.deleted is True
            assert join_dispatched == []
            assert slow_stub.del_fresh_calls == ["side-slow-1"]
            assert svc.db.get_test_voice_call(found["call_id"]) is None

        asyncio.run(_run())


def test_test_call_start_unknown_lookup_dismiss_and_lease_guards(tmp_path):
    from pydantic import ValidationError

    # Settings must reject interval >= ttl
    with pytest.raises(ValidationError):
        _make_settings(
            tmp_path,
            warden_test_call_heartbeat_interval_sec=50,
            warden_test_call_heartbeat_ttl_sec=45,
        )

    cfg = _make_settings(tmp_path, warden_test_call_max_concurrent=2)
    stub = _StubVoiceClient()
    stub.join_error = SessionStartUnknownError("session.start timed out")
    app = create_app(cfg, client_override=stub, enable_scheduler=False)

    with TestClient(app) as tc:
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-1")
        _seed_alive_account(svc, "acc-2")

        # Ambiguous start returns HTTP 502 with call_id + START_UNKNOWN + lookup recovery
        r_unk = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-1",
                "client_call_key": "unk-key-1111",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_unk.status_code == 502
        body_unk = r_unk.json()
        cid = body_unk["call_id"]
        assert cid
        assert r_unk.headers["x-test-call-id"] == cid
        assert body_unk["state"] == "start_unknown"
        assert body_unk["error_code"] == "START_UNKNOWN"

        r_lookup = tc.get("/api/test-call/accounts/acc-1/lookup?client_call_key=unk-key-1111")
        assert r_lookup.status_code == 200
        assert r_lookup.json()["call_id"] == cid
        assert r_lookup.json()["state"] == "start_unknown"

        # Account deletion is blocked by start_unknown until force dismissed
        assert tc.delete("/api/accounts/acc-1").status_code == 409
        r_dismiss = tc.post(f"/api/test-call/{cid}/end?force_dismiss_unknown=true")
        assert r_dismiss.status_code == 200
        assert r_dismiss.json()["deleted"] is True

        # Conflict returns existing call_id
        stub.join_error = None
        r_ok = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-2",
                "client_call_key": "ok-key-1111",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_ok.status_code == 201
        ok_body = r_ok.json()
        assert isinstance(ok_body["server_now"], float)
        cid2 = ok_body["call_id"]

        r_busy = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-2",
                "client_call_key": "ok-key-2222",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_busy.status_code == 409
        assert r_busy.json()["call_id"] == cid2
        assert r_busy.headers["x-test-call-id"] == cid2

        # Expired lease heartbeat rejected with 409
        svc.db.update_test_voice_call(cid2, {"expires_at": time.time() - 5.0})
        r_hb_exp = tc.post(f"/api/test-call/{cid2}/heartbeat")
        assert r_hb_exp.status_code == 409

        assert tc.post(f"/api/test-call/{cid2}/end").status_code == 200


def test_test_call_retry_exhaustion_suspends_and_held_delete_failure_persists_state(tmp_path):
    cfg = _make_settings(tmp_path)
    stub = _StubVoiceClient()
    app = create_app(cfg, client_override=stub, enable_scheduler=False)

    with TestClient(app) as tc:
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-1")

        # 1. Held GW teardown: voice.end_call succeeds, delete_voice_session fails -> DELETING_SESSION persisted
        r_start = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-1",
                "client_call_key": "persist-del-1111",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_start.status_code == 201
        cid = r_start.json()["call_id"]
        stub.del_held_result = TransientGatewayError("session busy on held gw")
        stub.del_fresh_result = TransientGatewayError("still busy on attempt 1")

        r_end = tc.post(f"/api/test-call/{cid}/end")
        assert r_end.status_code == 202
        assert r_end.json()["state"] == "deleting_session"
        assert len(stub.end_held_calls) == 1
        assert len(stub.end_fresh_calls) == 0  # must NOT re-run voice.end_call!

        # 2. Retry exhaustion at attempt 12 sets next_cleanup_at=None -> sweep stops retrying!
        svc.db.update_test_voice_call(cid, {"cleanup_attempts": 11, "next_cleanup_at": time.time() - 1.0})
        stub.del_fresh_calls.clear()
        asyncio.run(svc.sweep_test_voice_calls(now=time.time() + 10.0))
        row_ex = svc.db.get_test_voice_call(cid)
        assert row_ex is not None
        assert row_ex["cleanup_attempts"] == 12
        assert row_ex["next_cleanup_at"] is None
        assert len(stub.del_fresh_calls) == 1

        # Next sweeps MUST do nothing (no infinite loop!)
        asyncio.run(svc.sweep_test_voice_calls(now=time.time() + 1000.0))
        asyncio.run(svc.sweep_test_voice_calls(now=time.time() + 2000.0))
        assert len(stub.del_fresh_calls) == 1

        # Manual Retry Cleanup resets attempts & succeeds
        stub.del_fresh_result = True
        r_retry = tc.post(f"/api/test-call/{cid}/end")
        assert r_retry.status_code == 200
        assert r_retry.json()["deleted"] is True
        assert svc.db.get_test_voice_call(cid) is None


def test_test_call_join_404_rejection_skips_ending_call_and_frees_account(tmp_path):
    cfg = _make_settings(tmp_path)
    stub = _StubVoiceClient()
    app = create_app(cfg, client_override=stub, enable_scheduler=False)

    with TestClient(app) as tc:
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-404")

        # Case A: side_session_deleted=True -> HTTP 502, DB cleared immediately, no ending_call, account reusable
        stub.fail_after_before_join = True
        stub.join_error = VoiceJoinRejectedError(
            "voice.calls.join rejected: gateway status=404",
            status=404,
            error_code="not_found",
            side_session_deleted=True,
            wss_route="proxy",
        )
        r_404 = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-404",
                "client_call_key": "rej404-key-1111",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_404.status_code == 502
        assert r_404.json()["upstream_status"] == 404
        assert r_404.json()["error_code"] == "not_found"
        assert svc.db.count_pending_test_voice_call_cleanups() == 0
        assert stub.end_fresh_calls == []

        # Immediate next call on the same account is NOT blocked by account_busy
        stub.join_error = None
        stub.fail_after_before_join = False
        r_ok = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-404",
                "client_call_key": "rej404-key-2222",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_ok.status_code == 201
        assert tc.post(f"/api/test-call/{r_ok.json()['call_id']}/end").status_code == 200

        # Case B: side_session_deleted=False -> transitions to deleting_session (NEVER ending_call)
        stub.fail_after_before_join = True
        stub.join_error = VoiceJoinRejectedError(
            "voice.calls.join rejected: gateway status=404",
            status=404,
            error_code="not_found",
            side_session_deleted=False,
            wss_route="proxy",
        )
        r_404_defer = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-404",
                "client_call_key": "rej404-key-3333",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_404_defer.status_code == 502
        found = svc.db.get_test_voice_call_by_account_and_key("acc-404", "rej404-key-3333")
        assert found is not None
        assert found["state"] == _TestCallState.DELETING_SESSION.value
        assert bool(found["join_sent"]) is False
        assert stub.end_fresh_calls == []

        stub.del_fresh_result = True
        asyncio.run(svc.sweep_test_voice_calls(now=time.time() + 1.0))
        assert svc.db.get_test_voice_call(found["call_id"]) is None
        assert stub.end_fresh_calls == []
        assert "side-voice-1" in stub.del_fresh_calls

        # Case C: Post-200 plain VoiceProtocolError after on_before_join still falls back to ending_call
        stub.join_error = VoiceProtocolError("voice.calls.join returned no payload_b64")
        r_200_bad = tc.post(
            "/api/test-call",
            json={
                "account_id": "acc-404",
                "client_call_key": "rej404-key-4444",
                "offer_sdp": _sample_offer_sdp(),
            },
        )
        assert r_200_bad.status_code == 400
        found_bad = svc.db.get_test_voice_call_by_account_and_key("acc-404", "rej404-key-4444")
        assert found_bad is not None
        assert found_bad["state"] == _TestCallState.ENDING_CALL.value
        assert tc.post(f"/api/test-call/{found_bad['call_id']}/end").status_code == 200


def test_bounded_wake_reuses_newly_minted_tokens_and_handles_auth_then_sleep(tmp_path):
    cfg = _make_settings(tmp_path)

    class _WakeCountingClient(_StubVoiceClient):
        def __init__(self) -> None:
            super().__init__()
            self.hatch_mints = 0
            self.wake_calls = 0
            self.cap_attempts = 0

        def fetch_hatch_token(self, cookies, access_token, vm_id, timeout=None):
            self.hatch_mints += 1
            return f"ht-{self.hatch_mints}"

        def wake_vm(self, cookies, access_token, vm_id, retry_count=0, timeout=None):
            self.wake_calls += 1
            return {"ok": True}

        def fetch_voice_capabilities_sync(self, cookies, vm_id, access_token, hatch_token, timeout=None):
            self.cap_attempts += 1
            if self.cap_attempts in (1, 2):
                raise GatewayWakeNeededError("Refused WebSocket upgrade: 502")
            return super().fetch_voice_capabilities_sync(
                cookies, vm_id, access_token, hatch_token, timeout=timeout
            )

    stub = _WakeCountingClient()
    app = create_app(cfg, client_override=stub, enable_scheduler=False)
    with TestClient(app) as tc:
        svc: MuseAccountService = app.state.service
        _seed_alive_account(svc, "acc-wake")
        # Clear token cache so _execute_with_bounded_wake starts from an empty cache
        svc.db.update_account("acc-wake", {"cached_tokens_enc": None})

        r1 = tc.get("/api/test-call/accounts/acc-wake/capabilities")
        assert r1.status_code == 200
        assert r1.json()["woke_vm"] is True
        assert stub.wake_calls == 1
        # Must mint hatch_token ONCE across initial attempt + 2 wake rounds!
        assert stub.hatch_mints == 1

        # Auth rejection followed by sleeping upgrade on refreshed retry must enter wake loop
        class _AuthThenSleepClient(_WakeCountingClient):
            def fetch_voice_capabilities_sync(self, cookies, vm_id, access_token, hatch_token, timeout=None):
                self.cap_attempts += 1
                if self.cap_attempts == 1:
                    raise GatewayUpgradeAuthError("401 stale hatch")
                if self.cap_attempts == 2:
                    raise GatewayWakeNeededError("502 sleeping after refresh")
                return {
                    "cosmos_enabled": True,
                    "endpoint": {
                        "host": "meta-ai-realtime.facebook.com",
                        "port": 3478,
                        "vip_type": "META_AI",
                        "ip4": "57.145.11.131",
                        "ip6": None,
                        "enable_media_to_cosmos": True,
                    },
                    "active_voice": None,
                    "wss_route": "proxy",
                }

        stub2 = _AuthThenSleepClient()
        app2 = create_app(cfg, client_override=stub2, enable_scheduler=False)
        with TestClient(app2) as tc2:
            svc2: MuseAccountService = app2.state.service
            _seed_alive_account(svc2, "acc-auth-sleep")
            r2 = tc2.get("/api/test-call/accounts/acc-auth-sleep/capabilities")
            assert r2.status_code == 200
            assert r2.json()["woke_vm"] is True
            assert stub2.wake_calls == 1
