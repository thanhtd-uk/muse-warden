import asyncio
import json
import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from muse_cli.gateway import GatewayError

from muse_warden import muse_client
from muse_warden.alerts import AlertNotifier
from muse_warden.api import create_app
from muse_warden.config import Settings
from muse_warden.crypto import SecretBox, generate_master_key
from muse_warden.db import Database
from muse_warden.models import AccountCreate, AccountStatus
from muse_warden.models import TestChatState as _TestChatState
from muse_warden.muse_client import (
    ApprovalNotFoundError,
    CookieExpiredError,
    GatewayUpgradeAuthError,
    GatewayWakeNeededError,
    MediaNotFoundError,
    MediaTooLargeError,
    MuseClient,
    SendDeliveryUnknownError,
    SessionNotFoundError,
    SessionStartUnknownError,
    TransientGatewayError,
    classify_media_kind,
    detect_public_media_kind,
    normalize_reaction_emojis,
    safe_media_content_type,
    sanitize_external_url,
)
from muse_warden.service import MuseAccountService
from muse_warden.service import TestChatCleanupPendingError as _TestChatCleanupPendingError
from muse_warden.service import TestChatInvalidStateError as _TestChatInvalidStateError
from muse_warden.sse import EventBroker


class StubChatClient:
    def __init__(self):
        self.access_token = "at_tok"
        self.vm_id = "vm-tc"
        self.hatch_token = "ht_tok"
        self.start_calls = []
        self.send_calls = []
        self.history_calls = []
        self.delete_calls = []
        self.decide_calls = []
        self.wake_calls = []
        self.hatch_calls = 0
        self.events_by_session: dict[str, list[dict]] = {}
        self.approvals_by_session: dict[str, list[dict] | None] = {}
        self.media_by_ref: dict[str, tuple[str, bytes]] = {}
        self.stream_events: list[tuple[str, dict]] = []
        self.next_seq = 1
        self.start_behavior = None
        self.send_behavior = None
        self.history_behavior = None
        self.delete_behavior = None
        self.decide_behavior = None
        self.stream_behavior = None
        self.media_behavior = None

    def fetch_access_token(self, cookies, timeout=None):
        if "expired" in cookies:
            raise CookieExpiredError("401 invalid")
        return self.access_token

    def fetch_session_info(self, cookies, timeout=None):
        return {"vm_id": self.vm_id}

    def fetch_hatch_token(self, cookies, access_token, vm_id, timeout=None):
        self.hatch_calls += 1
        return self.hatch_token

    def wake_vm(self, cookies, access_token, vm_id, retry_count=0, timeout=None):
        self.wake_calls.append((vm_id, access_token, retry_count))
        return {"ok": True}

    def probe_gateway(self, cookies, vm_id, access_token, hatch_token, fetch_identity=False):
        return {"health": {"ok": True}, "identity": {"name": "Muse"}}

    def start_test_session_sync(
        self, cookies, vm_id, access_token, hatch_token, title="[warden-test]", timeout=None, on_created=None
    ):
        self.start_calls.append((vm_id, title, timeout))
        if self.start_behavior:
            sid = self.start_behavior(vm_id, title, timeout)
            if on_created:
                on_created(sid)
            return sid
        sid = f"sess-{len(self.start_calls)}"
        self.events_by_session.setdefault(sid, [])
        if on_created:
            on_created(sid)
        return sid

    def send_test_message_sync(
        self, cookies, vm_id, node_id, access_token, hatch_token, session_id, text, timeout=None
    ):
        self.send_calls.append((vm_id, session_id, text, timeout))
        if self.send_behavior:
            return self.send_behavior(vm_id, session_id, text, timeout)
        evs = self.events_by_session.setdefault(session_id, [])
        seq_u = self.next_seq
        self.next_seq += 1
        evs.append(
            {
                "seq": seq_u,
                "event_name": "message.user",
                "payload": {"role": "user", "message_id": f"u-{seq_u}", "display_text": text},
            }
        )
        seq_a = self.next_seq
        self.next_seq += 1
        evs.append(
            {
                "seq": seq_a,
                "event_name": "message.assistant",
                "payload": {
                    "role": "assistant",
                    "message_id": f"a-{seq_a}",
                    "display_text": f"reply:{text}",
                    "status": "completed",
                },
            }
        )
        return {"sent": True}

    def fetch_test_history_sync(
        self, cookies, vm_id, access_token, hatch_token, session_id, limit=40, timeout=None
    ):
        self.history_calls.append((vm_id, session_id, limit, timeout))
        if self.history_behavior:
            return self.history_behavior(vm_id, session_id, limit, timeout)
        return list(self.events_by_session.get(session_id, []))[-limit:]

    def fetch_test_history_with_approvals_sync(
        self, cookies, vm_id, access_token, hatch_token, session_id, limit=40, timeout=None
    ):
        events = self.fetch_test_history_sync(
            cookies, vm_id, access_token, hatch_token, session_id, limit=limit, timeout=timeout
        )
        approvals = self.approvals_by_session.get(session_id, [])
        return events, None if approvals is None else list(approvals)

    def decide_test_approval_sync(
        self,
        cookies,
        vm_id,
        access_token,
        hatch_token,
        session_id,
        approval_id,
        decision,
        timeout=None,
    ):
        self.decide_calls.append((vm_id, session_id, approval_id, decision, timeout))
        if self.decide_behavior:
            return self.decide_behavior(vm_id, session_id, approval_id, decision, timeout)
        cur = self.approvals_by_session.get(session_id) or []
        found = next((a for a in cur if a.get("approval_id") == approval_id), None)
        if not found:
            raise ApprovalNotFoundError(f"Approval `{approval_id}` not pending for `{session_id}`")
        self.approvals_by_session[session_id] = [
            a for a in cur if a.get("approval_id") != approval_id
        ]
        return {"approval_id": approval_id, "decision": decision, "ok": True}

    def delete_test_session_sync(
        self, cookies, vm_id, access_token, hatch_token, session_id, timeout=None
    ):
        self.delete_calls.append((vm_id, session_id, timeout))
        if self.delete_behavior:
            return self.delete_behavior(vm_id, session_id, timeout)
        self.events_by_session.pop(session_id, None)
        self.approvals_by_session.pop(session_id, None)
        return True

    def stream_test_events_sync(
        self,
        cookies,
        vm_id,
        access_token,
        hatch_token,
        session_id,
        stop_event,
        on_event,
        *,
        after_chat_event_seq=0,
        max_duration_sec=240.0,
        connect_timeout=None,
    ):
        if self.stream_behavior:
            return self.stream_behavior(
                cookies,
                vm_id,
                access_token,
                hatch_token,
                session_id,
                stop_event,
                on_event,
                after_chat_event_seq=after_chat_event_seq,
                max_duration_sec=max_duration_sec,
            )
        on_event("stream_ready", {"muse_session_id": session_id, "ts_ms": 1000})
        for name, payload in list(self.stream_events):
            if stop_event.is_set():
                break
            on_event(name, dict(payload))

    def stream_test_media_sync(
        self,
        cookies,
        vm_id,
        access_token,
        hatch_token,
        sandbox_ref,
        stop_event,
        on_headers,
        on_chunk,
        *,
        max_bytes=50 * 1024 * 1024,
        fallback_mime=None,
        timeout_sec=120.0,
    ):
        if self.media_behavior:
            return self.media_behavior(
                sandbox_ref, stop_event, on_headers, on_chunk, max_bytes=max_bytes
            )
        entry = self.media_by_ref.get(sandbox_ref)
        if not entry:
            raise MediaNotFoundError(f"Media `{sandbox_ref}` not found")
        ct, payload = entry
        if len(payload) > max_bytes:
            raise MediaTooLargeError("Too large")
        on_headers(ct or fallback_mime or "application/octet-stream", len(payload))
        on_chunk(payload)


def _build_service(tmp_path, client=None, idle_ttl=900):
    key = generate_master_key()
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=key,
        WARDEN_DB_PATH=str(tmp_path / "tc.db"),
        WARDEN_AUTH_MODE="none",
        WARDEN_TEST_CHAT_IDLE_TTL_SEC=idle_ttl,
    )
    db = Database(settings.warden_db_path)
    box = SecretBox(key)
    stub = client or StubChatClient()
    svc = MuseAccountService(settings, db, box, stub, AlertNotifier(), EventBroker())
    return svc, stub, db


# -- MuseClient Unit Tests ----------------------------------------------------


def test_muse_client_test_chat_methods_and_error_mapping(monkeypatch):
    calls = []

    class FakeGw:
        def __init__(self, *_a, **_kw):
            self.closed = False

        def call_json(self, method, path_params=None, body=None, query=None, timeout=30):
            calls.append(("call_json", method, body, timeout))
            if method == "session.start":
                if start_mode == "timeout":
                    raise TimeoutError("start timed out")
                if start_mode == "bad_req":
                    raise GatewayError(400, "bad")
                return {"session_id": "s-123"}
            if method == "session.rename":
                raise GatewayError(500, "rename flaky")
            if method == "chat.history":
                if hist_mode == "404":
                    raise GatewayError(404, '{"error":{"code":"not_found"}}')
                return {
                    "chat_events": [
                        {"seq": 5, "event_name": "message.assistant"},
                        {"seq": 2, "event_name": "message.user"},
                    ]
                }
            if method == "session.delete":
                if del_mode == "404":
                    raise GatewayError(404, "session not found")
                return {"ok": True}
            return {}

        def request(self, method, path_params=None, body=None, query=None, timeout=30, route=None):
            calls.append(("request", method, body, timeout))
            if send_mode == "404":
                raise GatewayError(404, "session not found")
            if send_mode == "reset":
                raise GatewayError(-1, "stream reset")
            if send_mode == "timeout":
                raise TimeoutError("echo timed out")
            return b'{"ok":true}\n'

        def close(self):
            self.closed = True

    start_mode = "ok"
    send_mode = "ok"
    hist_mode = "ok"
    del_mode = "ok"
    monkeypatch.setattr(muse_client, "Gateway", FakeGw)
    client = MuseClient()

    # 1. start_test_session_sync ignores rename failure and returns session_id
    sid = client.start_test_session_sync("hatch_sess=x", "vm-1", "at", "ht", title="[warden-test]")
    assert sid == "s-123"
    assert calls[0][1] == "session.start"
    assert calls[1][1] == "session.rename"

    start_mode = "timeout"
    with pytest.raises(SessionStartUnknownError):
        client.start_test_session_sync("hatch_sess=x", "vm-1", "at", "ht")
    start_mode = "bad_req"
    with pytest.raises(TransientGatewayError):
        client.start_test_session_sync("hatch_sess=x", "vm-1", "at", "ht")

    # 2. send_test_message_sync requires non-empty session_id, uses gw.request, maps 404/reset/timeout
    with pytest.raises(ValueError):
        client.send_test_message_sync("hatch_sess=x", "vm-1", "n1", "at", "ht", "", "hi")

    assert client.send_test_message_sync("hatch_sess=x", "vm-1", "n1", "at", "ht", "s-123", "hi") == {"sent": True}
    send_mode = "404"
    with pytest.raises(SessionNotFoundError):
        client.send_test_message_sync("hatch_sess=x", "vm-1", "n1", "at", "ht", "s-123", "hi")
    send_mode = "reset"
    with pytest.raises(SendDeliveryUnknownError):
        client.send_test_message_sync("hatch_sess=x", "vm-1", "n1", "at", "ht", "s-123", "hi")
    send_mode = "timeout"
    with pytest.raises(SendDeliveryUnknownError):
        client.send_test_message_sync("hatch_sess=x", "vm-1", "n1", "at", "ht", "s-123", "hi")

    # 3. fetch_test_history_sync sorts ascending by seq and maps 404
    with pytest.raises(ValueError):
        client.fetch_test_history_sync("hatch_sess=x", "vm-1", "at", "ht", "   ")
    evs = client.fetch_test_history_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123")
    assert [e["seq"] for e in evs] == [2, 5]
    hist_mode = "404"
    with pytest.raises(SessionNotFoundError):
        client.fetch_test_history_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123")

    # 4. delete_test_session_sync requires session_id, treats 404 as deleted, NEVER treats 500 dependency_not_found as deleted
    with pytest.raises(ValueError):
        client.delete_test_session_sync("hatch_sess=x", "vm-1", "at", "ht", "")
    del_mode = "404"
    assert client.delete_test_session_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123") is True
    assert MuseClient._is_session_missing_error(GatewayError(500, '{"error":{"code":"dependency_not_found"}}')) is False
    assert MuseClient._is_session_missing_error(GatewayError(404, '{"error":{"code":"not_found"}}')) is True


def test_muse_client_scoped_approvals_decide_and_delete_unblock(monkeypatch):
    calls = []
    pending_items = [
        {
            "approval_id": "ap-target",
            "status": "pending",
            "action_label": "Upload a file and create a public link",
            "display_name": "Muse storage",
            "short_explanation": "Upload video from side chat",
            "payload_preview": "File: demo.mp4",
            "decision_options": ["allow_once", "allow_always", "deny", "deny_always"],
            "requested_at_ms": 1700000001000,
            "runtime_request_trace": {"thread_id": "s-123"},
        },
        {
            "approval_id": "ap-main-chat",
            "status": "pending",
            "action_label": "Send email",
            "decision_options": ["allow_once", "deny"],
            "runtime_request_trace": {"thread_id": None},
        },
        {
            "approval_id": "ap-other-side",
            "status": "pending",
            "action_label": "Run tool",
            "decision_options": ["allow_once", "deny"],
            "runtime_request_trace": {"thread_id": "s-other"},
        },
    ]

    class FakeGw:
        def __init__(self, *_a, **_kw):
            self.delete_attempt = 0

        def call_json(self, method, path_params=None, body=None, query=None, timeout=30):
            calls.append((method, path_params, body))
            if method == "chat.history":
                return {"chat_events": [{"seq": 1, "event_name": "message.user"}]}
            if method == "egress.approvals":
                if approvals_mode == "err":
                    raise GatewayError(500, "sentinel error")
                if approvals_mode == "timeout":
                    raise TimeoutError()
                return {"pending": list(pending_items)}
            if method == "egress.approval.decide":
                aid = (path_params or {}).get("approval_id")
                pending_items[:] = [p for p in pending_items if p["approval_id"] != aid]
                return {"approval": {"approval_id": aid}}
            if method == "chat.cancel":
                return {"cancelled": True}
            if method == "session.delete":
                if del_mode == "conflict_then_ok":
                    self.delete_attempt += 1
                    if self.delete_attempt == 1:
                        raise GatewayError(
                            -1, "api error: {'code': 'conflict', 'message': 'active run'}"
                        )
                    return {"deleted": True}
                if del_mode == "non_conflict_500":
                    raise GatewayError(500, '{"error":{"code":"internal_error"}}')
                return {"deleted": True}
            return {}

        def close(self):
            pass

    approvals_mode = "ok"
    del_mode = "conflict_then_ok"
    monkeypatch.setattr(muse_client, "Gateway", FakeGw)
    monkeypatch.setattr(muse_client.time, "sleep", lambda _s: None)
    client = MuseClient()

    # 1. History + strictly scoped approvals (never Main Chat or other side chat, never *_always)
    pending_items.append(dict(pending_items[0]))
    evs, apps = client.fetch_test_history_with_approvals_sync(
        "hatch_sess=x", "vm-1", "at", "ht", "s-123"
    )
    assert len(evs) == 1
    assert len(apps) == 1
    assert apps[0]["approval_id"] == "ap-target"
    assert apps[0]["decision_options"] == ["allow_once", "deny"]
    assert apps[0]["reason"] == "Upload video from side chat"

    for approvals_mode in ("err", "timeout"):
        evs2, apps2 = client.fetch_test_history_with_approvals_sync(
            "hatch_sess=x", "vm-1", "at", "ht", "s-123"
        )
        assert len(evs2) == 1 and apps2 is None
    approvals_mode = "ok"

    # 2. decide_test_approval_sync enforces strict session ownership and valid decisions
    restricted = dict(pending_items[0], approval_id="ap-restricted", decision_options=["allow_always"])
    pending_items.append(restricted)
    for options in (None, [], ["allow_always"], "allow_once"):
        rows = [dict(restricted, decision_options=options)]
        scoped = client._extract_scoped_approvals({"pending": rows}, "s-123")
        assert scoped[0]["decision_options"] == (["allow_once", "deny"] if options in (None, []) else [])
    pending_items.append(dict(restricted, decision_options=["deny"]))
    calls.clear()
    for decision in ("allow_once", "deny"):
        with pytest.raises(ValueError, match="not allowed"):
            client.decide_test_approval_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123", "ap-restricted", decision)
    with pytest.raises(ApprovalNotFoundError):
        client.decide_test_approval_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123", "ap-main-chat", "allow_once")
    with pytest.raises(ApprovalNotFoundError):
        client.decide_test_approval_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123", "ap-other-side", "deny")
    with pytest.raises(ValueError):
        client.decide_test_approval_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123", "ap-target", "allow_always")
    assert not any(c[0] == "egress.approval.decide" for c in calls)

    res_dec = client.decide_test_approval_sync(
        "hatch_sess=x", "vm-1", "at", "ht", "s-123", "ap-target", "allow_once"
    )
    assert res_dec == {"approval_id": "ap-target", "decision": "allow_once", "ok": True}
    assert ("egress.approval.decide", {"approval_id": "ap-target"}, {"approval_id": "ap-target", "decision": "allow_once"}) in calls

    # 3. delete_test_session_sync unblocks active/approval-gated run via scoped deny + chat.cancel + retry
    pending_items.append(
        {
            "approval_id": "ap-stuck-2",
            "status": "pending",
            "action_label": "Upload",
            "decision_options": ["allow_once", "deny"],
            "runtime_request_trace": {"thread_id": "s-123"},
        }
    )
    calls.clear()
    assert client.delete_test_session_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123") is True
    assert ("egress.approval.decide", {"approval_id": "ap-stuck-2"}, {"approval_id": "ap-stuck-2", "decision": "deny"}) in calls
    # Never denied Main Chat or other session's approvals!
    assert not any(
        c[0] == "egress.approval.decide" and (c[1] or {}).get("approval_id") in ("ap-main-chat", "ap-other-side", "ap-restricted")
        for c in calls
    )
    assert ("chat.cancel", None, {"session_id": "s-123"}) in calls
    assert sum(1 for c in calls if c[0] == "session.delete") == 2

    # Non-conflict 500 error raises TransientGatewayError immediately without calling chat.cancel
    calls.clear()
    del_mode = "non_conflict_500"
    with pytest.raises(TransientGatewayError):
        client.delete_test_session_sync("hatch_sess=x", "vm-1", "at", "ht", "s-123")
    assert not any(c[0] == "chat.cancel" for c in calls)


def test_normalize_reactions_subscribe_scoping_and_stream_reader(monkeypatch):
    # 1. Reaction normalization (Unicode, Hatch tokens, dicts, dedupe, ignore unknown hatch:)
    assert normalize_reaction_emojis("hatch:facebook_thumbs_up_v1") == ["👍"]
    assert normalize_reaction_emojis(["hatch:heart_v1", "🎉", "🎉", "hatch:unknown_xyz", {"emoji": "🔥"}]) == [
        "🫶",
        "🎉",
        "🔥",
    ]
    assert normalize_reaction_emojis(None) == []

    # 2. _normalize_subscribe_event strict side-chat scoping + event mapping
    # Main chat events (is_thread=False) and other-session events must be dropped
    assert (
        MuseClient._normalize_subscribe_event(
            {
                "event": "delta.text_append",
                "payload": {"is_thread": False, "text": "leak"},
            },
            "s-123",
        )
        is None
    )
    assert (
        MuseClient._normalize_subscribe_event(
            {
                "event": "agent.status",
                "payload": {"session_id": "s-other", "activity_text": "Working"},
            },
            "s-123",
        )
        is None
    )
    assert (
        MuseClient._normalize_subscribe_event(
            {
                "event": "reactions.updated",
                "payload": {"message_id": "m-1", "reactions": ["🎉"]},
            },
            "s-123",
        )
        is None  # missing session_id must not pass
    )

    act = MuseClient._normalize_subscribe_event(
        {
            "event": "agent.status",
            "ts_ms": 1234,
            "payload": {
                "session_id": "s-123",
                "is_thread": True,
                "activity_code": "thinking",
                "activity_text": "Thinking",
            },
        },
        "s-123",
    )
    assert act == ("activity", {"code": "thinking", "text": "Thinking", "emoji": None, "detail": "", "ts_ms": 1234})

    td = MuseClient._normalize_subscribe_event(
        {
            "event": "delta.text_append",
            "payload": {"session_id": "s-123", "message_id": "m-1", "message_seq": 7, "text": "Xin "},
        },
        "s-123",
    )
    assert td == ("text_delta", {"message_id": "m-1", "seq": 7, "text": "Xin ", "ts_ms": td[1]["ts_ms"]})

    react = MuseClient._normalize_subscribe_event(
        {
            "event": "reactions.updated",
            "payload": {
                "session_id": "s-123",
                "is_thread": True,
                "message_id": "m-u1",
                "reactions": ["hatch:facebook_thumbs_up_v1", "🎉"],
            },
        },
        "s-123",
    )
    assert react[0] == "reactions"
    assert react[1]["reactions"] == ["👍", "🎉"]

    # approvals.snapshot filtered strictly to s-123
    snap = MuseClient._normalize_subscribe_event(
        {
            "event": "approvals.snapshot",
            "payload": {
                "pending_approvals": [
                    {"approval_id": "ap-1", "status": "pending", "scope": {"thread_id": "s-123"}, "display": {"action_label": "Upload"}},
                    {"approval_id": "ap-main", "status": "pending", "scope": {}},
                ]
            },
        },
        "s-123",
    )
    assert snap[0] == "approvals"
    assert [a["approval_id"] for a in snap[1]["pending_approvals"]] == ["ap-1"]
    assert MuseClient._normalize_subscribe_event(
        {"event": "approvals.snapshot", "payload": {"pending": {}}}, "s-123"
    ) is None

    # 3. stream_test_events_sync parses NDJSON across TimeoutError and exits cleanly on stop_event
    ndjson_line1 = json.dumps(
        {"event": "agent.status", "payload": {"session_id": "s-123", "is_thread": True, "activity_text": "Thinking"}}
    ).encode() + b"\n"
    ndjson_line2 = (
        json.dumps(
            {"event": "delta.text_append", "payload": {"session_id": "s-123", "message_id": "m-2", "text": "Hi!"}}
        ).encode()
        + b"\n"
    )

    class FakeStreamGw:
        def __init__(self, *_a, **_kw):
            self.closed = False
            self.step = 0
            self.opened = []

        def _open(self, method, body=None, **_kw):
            self.opened.append((method, body))
            return 11

        def _read_frame(self, deadline=None):
            self.step += 1
            if self.step == 1:
                return SimpleNamespace(
                    stream_id=11,
                    WhichOneof=lambda _k: "response",
                    response=SimpleNamespace(status=200, body=ndjson_line1, end_body=False),
                )
            if self.step == 2:
                raise TimeoutError("1s poll timeout")
            if self.step == 3:
                return SimpleNamespace(
                    stream_id=11,
                    WhichOneof=lambda _k: "body_chunk",
                    body_chunk=SimpleNamespace(data=ndjson_line2, end_body=True),
                )
            raise TimeoutError("idle")

        def close(self):
            self.closed = True

    fake_gw_holder = []

    def fake_gw_factory(*_a, **_kw):
        gw = FakeStreamGw()
        fake_gw_holder.append(gw)
        return gw

    monkeypatch.setattr(muse_client, "Gateway", fake_gw_factory)
    client = MuseClient()
    collected = []
    stop_ev = threading.Event()
    client.stream_test_events_sync(
        "hatch_sess=x",
        "vm-1",
        "at",
        "ht",
        "s-123",
        stop_ev,
        lambda name, data: collected.append((name, data)),
        after_chat_event_seq=5,
        max_duration_sec=10.0,
    )
    assert fake_gw_holder[0].closed is True
    assert fake_gw_holder[0].opened[0][0] == "chat.subscribe"
    assert fake_gw_holder[0].opened[0][1]["after_chat_event_seq"] == 5
    assert [c[0] for c in collected] == ["stream_ready", "activity", "text_delta"]
    assert collected[2][1]["text"] == "Hi!"


def test_media_classification_safety_and_noise_media_streamer(monkeypatch):
    # 1. Safety & classification helpers
    assert classify_media_kind(None, None, "sandbox://workspace/out.MP4?v=1") == "video"
    assert classify_media_kind(None, "audio/mpeg", "sandbox://workspace/clip.bin") == "audio"
    assert classify_media_kind(None, "image/svg+xml", "sandbox://workspace/bad.svg") == "file"

    assert safe_media_content_type("image/png", "a.png") == ("image/png", True)
    assert safe_media_content_type("video/mp4; codecs=avc1", "v.mp4") == ("video/mp4", True)
    assert safe_media_content_type("audio/mpeg", "a.mp3") == ("audio/mpeg", True)
    assert safe_media_content_type("image/svg+xml", "bad.svg") == ("application/octet-stream", False)
    assert safe_media_content_type("text/html", "evil.html") == ("application/octet-stream", False)

    assert sanitize_external_url("https://muse.ai/files/demo.mp4") == "https://muse.ai/files/demo.mp4"
    assert sanitize_external_url("javascript:alert(1)") is None
    assert sanitize_external_url("data:text/html,hi") is None

    assert detect_public_media_kind("https://muse.ai/files/abc/demo.mp4") == "video"
    assert detect_public_media_kind("https://cdn.muse.ai/files/a.mp3") == "audio"
    assert detect_public_media_kind("https://muse.ai/files/pic.webp") == "image"
    assert detect_public_media_kind("https://example.com/demo.mp4") is None

    # 2. stream_test_media_sync reads headers + multi-chunk binary, handles 404 and size limit
    class FakeMediaGw:
        def __init__(self, *_a, **_kw):
            self.closed = False
            self.step = 0
            self.opened = []

        def _open(self, method, route=None, **_kw):
            self.opened.append((method, route))
            return 21

        def _read_frame(self, deadline=None):
            self.step += 1
            if mode == "404":
                return SimpleNamespace(
                    stream_id=21,
                    WhichOneof=lambda _k: "response",
                    response=SimpleNamespace(status=404, headers=[], body=b"missing", end_body=True),
                )
            if self.step == 1:
                hdrs = [
                    SimpleNamespace(key="Content-Type", value="audio/mpeg"),
                    SimpleNamespace(key="Content-Length", value="10"),
                ]
                return SimpleNamespace(
                    stream_id=21,
                    WhichOneof=lambda _k: "response",
                    response=SimpleNamespace(status=200, headers=hdrs, body=b"ID3__", end_body=False),
                )
            if self.step == 2:
                return SimpleNamespace(
                    stream_id=21,
                    WhichOneof=lambda _k: "body_chunk",
                    body_chunk=SimpleNamespace(data=b"AUDIO", end_body=True),
                )
            raise TimeoutError("done")

        def close(self):
            self.closed = True

    mode = "ok"
    gw_holder = []

    def fake_gw(*_a, **_kw):
        g = FakeMediaGw()
        gw_holder.append(g)
        return g

    monkeypatch.setattr(muse_client, "Gateway", fake_gw)
    client = MuseClient()
    got_hdrs = []
    got_bytes = []
    client.stream_test_media_sync(
        "hatch_sess=x",
        "vm-1",
        "at",
        "ht",
        "sandbox://workspace/clip.mp3",
        threading.Event(),
        lambda ct, cl: got_hdrs.append((ct, cl)),
        lambda data: got_bytes.append(data),
    )
    assert got_hdrs == [("audio/mpeg", 10)]
    assert b"".join(got_bytes) == b"ID3__AUDIO"
    assert gw_holder[0].opened[0][1]["path"] == "/media/raw/workspace/clip.mp3"
    assert gw_holder[0].closed is True

    # Oversize raises MediaTooLargeError and closes Gateway
    gw_holder.clear()
    with pytest.raises(MediaTooLargeError):
        client.stream_test_media_sync(
            "hatch_sess=x",
            "vm-1",
            "at",
            "ht",
            "sandbox://workspace/clip.mp3",
            threading.Event(),
            lambda *_a: None,
            lambda *_a: None,
            max_bytes=5,
        )
    assert gw_holder[0].closed is True

    # 404 raises MediaNotFoundError and closes Gateway
    mode = "404"
    gw_holder.clear()
    with pytest.raises(MediaNotFoundError):
        client.stream_test_media_sync(
            "hatch_sess=x",
            "vm-1",
            "at",
            "ht",
            "sandbox://workspace/missing.mp3",
            threading.Event(),
            lambda *_a: None,
            lambda *_a: None,
        )
    assert gw_holder[0].closed is True


# -- Service State Machine, Burst, Auto-Wake, Prompt, Sweeper -----------------


async def test_lazy_create_burst_send_no_event_trace_and_system_prompt_projection(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="AliveAcc", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True)
        )
        # Cannot start Test Chat when status is NEW (must be ALIVE)
        with pytest.raises(_TestChatInvalidStateError):
            await svc.create_test_chat(acc.id)

        await svc.probe_account(acc.id)
        events_before = len(db.list_events(acc.id, limit=200))

        # 1. Lazy creation does 0 Muse calls; closing clean `new` session does 0 Muse calls
        tc_unused = await svc.create_test_chat(acc.id)
        assert stub.start_calls == []
        close_unused = await svc.close_test_chat(tc_unused.chat_id)
        assert close_unused.deleted is True
        assert stub.delete_calls == []
        assert db.get_test_chat_session(tc_unused.chat_id) is None

        # 2. Active chat with optional System Prompt + burst sends ("chat dồn")
        tc = await svc.create_test_chat(acc.id)
        r1 = await svc.send_test_chat_message(tc.chat_id, "first msg", instructions="Be concise.")
        assert r1.status == "sent"
        assert r1.muse_session_id == "sess-1"
        assert r1.instructions_applied is True
        assert "[Session Instructions]\nBe concise.\n[/Session Instructions]\n\nfirst msg" == stub.send_calls[0][2]

        # Burst 2nd message + identical literal text to verify non-regex exact seq binding
        r2 = await svc.send_test_chat_message(tc.chat_id, "first msg", instructions="Ignored later")
        assert r2.status == "sent"
        assert len(stub.start_calls) == 1
        assert stub.send_calls[1][2] == "first msg"

        # Inject a 3rd message containing literal "[Session Instructions]" with reaction and a delta.presentation image event
        stub.events_by_session["sess-1"].append(
            {
                "seq": 99,
                "event_name": "message.user",
                "reaction_emoji": "hatch:facebook_thumbs_up_v1",
                "payload": {
                    "role": "user",
                    "message_id": "u-99",
                    "display_text": "[Session Instructions]\nuser literal\n[/Session Instructions]\n\nhello",
                },
            }
        )
        stub.events_by_session["sess-1"].append(
            {
                "seq": 100,
                "event_name": "delta.presentation",
                "payload": {
                    "role": "assistant",
                    "message_id": "p-100",
                    "kind": "image",
                    "data": {
                        "images": [{"path": "sandbox://workspace/chart.png", "label": "chart.png"}] * 2
                    },
                },
            }
        )

        # History GET does NOT renew expires_at
        sess_before_hist = db.get_test_chat_session(tc.chat_id)
        assert sess_before_hist is not None
        hist = await svc.get_test_chat_history(tc.chat_id)
        sess_after_hist = db.get_test_chat_session(tc.chat_id)
        assert sess_after_hist is not None
        assert sess_after_hist["expires_at"] == sess_before_hist["expires_at"]

        user_msgs = [m for m in hist.messages if m.role == "user"]
        assert user_msgs[0].text == "first msg"
        assert user_msgs[1].text == "first msg"
        assert "[Session Instructions]" in user_msgs[2].text  # preserved verbatim!
        assert user_msgs[2].reactions == ["👍"]
        pres_msgs = [m for m in hist.messages if m.media]
        assert len(pres_msgs) == 1
        assert len(pres_msgs[0].media) == 1
        assert pres_msgs[0].media[0].kind == "image"
        assert pres_msgs[0].media[0].label == "chart.png"
        assert pres_msgs[0].media[0].url.startswith(f"/api/test-chat/{tc.chat_id}/media/")
        assert tc.chat_id in svc._test_chat_media

        # Verify ZERO chat content or prompt stored anywhere in SQLite
        raw_dump = json.dumps(db.get_test_chat_session(tc.chat_id))
        assert "Be concise" not in raw_dump
        assert "first msg" not in raw_dump

        # Close deletes both Muse side chat and DB row, and clears RAM (including media registry!)
        closed = await svc.close_test_chat(tc.chat_id)
        assert closed.deleted is True
        assert stub.delete_calls == [("vm-tc", "sess-1", 12.0)]
        assert db.get_test_chat_session(tc.chat_id) is None
        assert tc.chat_id not in svc._test_chat_prompts
        assert tc.chat_id not in svc._test_chat_media

        # Zero trace in account_events!
        assert len(db.list_events(acc.id, limit=200)) == events_before
    finally:
        await svc.shutdown()
        db.close()


@pytest.mark.parametrize("upstream_error", [False, True])
async def test_media_eof_with_full_queue_releases_stream_slot(tmp_path, monkeypatch, upstream_error):
    svc, stub, db = _build_service(tmp_path)
    eof_blocked = asyncio.Event()
    start_chunks = threading.Event()

    class ObservedQueue(asyncio.Queue):
        async def put(self, item):
            if item is None and self.full():
                eof_blocked.set()
            await super().put(item)

    chunks = [bytes([i]) for i in range(16)]

    def produce(_ref, stop_event, on_headers, on_chunk, **_kwargs):
        on_headers("video/mp4", None)
        assert start_chunks.wait(timeout=5)
        for chunk in chunks:
            on_chunk(chunk)
        if upstream_error:
            raise TransientGatewayError("upstream interrupted")

    try:
        acc = await svc.create_account(AccountCreate(name="Media", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True))
        await svc.probe_account(acc.id)
        chat = await svc.create_test_chat(acc.id)
        await svc.send_test_chat_message(chat.chat_id, "hello")
        media = svc._register_test_chat_media(chat.chat_id, {"path": "sandbox://workspace/clip.mp4"})
        assert media is not None
        stub.media_behavior = produce
        monkeypatch.setattr(asyncio, "Queue", ObservedQueue)
        _, body = await svc.open_test_chat_media_stream(chat.chat_id, media.media_id)
        start_chunks.set()
        try:
            await asyncio.wait_for(eof_blocked.wait(), timeout=5)
            for chunk in chunks:
                assert await asyncio.wait_for(anext(body), timeout=2) == chunk
            with pytest.raises(TransientGatewayError if upstream_error else StopAsyncIteration):
                await asyncio.wait_for(anext(body), timeout=2)
            assert not svc._test_chat_media_streams
        finally:
            await body.aclose()
    finally:
        start_chunks.set()
        await svc.shutdown()
        db.close()


@pytest.mark.parametrize("expire_while_waiting", [False, True])
async def test_media_stream_stops_at_expiry(tmp_path, monkeypatch, expire_while_waiting):
    svc, stub, db = _build_service(tmp_path)
    waiting_for_chunk = asyncio.Event()
    release_chunk = threading.Event()

    class ObservedQueue(asyncio.Queue):
        async def get(self):
            waiting_for_chunk.set()
            return await super().get()

    def produce(_ref, _stop_event, on_headers, on_chunk, **_kwargs):
        on_headers("video/mp4", None)
        assert release_chunk.wait(timeout=5)
        on_chunk(b"expired chunk")

    try:
        acc = await svc.create_account(AccountCreate(
            name="Expiring Media", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True
        ))
        await svc.probe_account(acc.id)
        chat = await svc.create_test_chat(acc.id)
        await svc.send_test_chat_message(chat.chat_id, "hello")
        media = svc._register_test_chat_media(chat.chat_id, {"path": "sandbox://workspace/clip.mp4"})
        assert media is not None
        stub.media_behavior = produce
        monkeypatch.setattr(asyncio, "Queue", ObservedQueue)
        _, body = await svc.open_test_chat_media_stream(chat.chat_id, media.media_id)
        if not expire_while_waiting:
            db.update_test_chat_session(chat.chat_id, {"expires_at": time.time() - 1})
        next_chunk = asyncio.create_task(anext(body))
        try:
            if expire_while_waiting:
                await asyncio.wait_for(waiting_for_chunk.wait(), timeout=2)
                db.update_test_chat_session(chat.chat_id, {"expires_at": time.time() - 1})
            release_chunk.set()
            with pytest.raises(StopAsyncIteration):
                await asyncio.wait_for(next_chunk, timeout=2)
            assert waiting_for_chunk.is_set() is expire_while_waiting
            assert chat.chat_id not in svc._test_chat_media_streams
        finally:
            if not next_chunk.done():
                next_chunk.cancel()
                await asyncio.gather(next_chunk, return_exceptions=True)
            await body.aclose()
    finally:
        release_chunk.set()
        await svc.shutdown()
        db.close()


async def test_sse_missing_session_removes_local_chat_and_publishes_status(tmp_path):
    svc, stub, db = _build_service(tmp_path)

    def missing(*_args, **_kwargs):
        raise SessionNotFoundError("Session disappeared")

    try:
        acc = await svc.create_account(AccountCreate(
            name="Missing Chat", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True
        ))
        await svc.probe_account(acc.id)
        chat = await svc.create_test_chat(acc.id)
        cid = chat.chat_id
        await svc.send_test_chat_message(cid, "hello", instructions="private")
        assert cid in svc._test_chat_prompts
        assert cid in svc._test_chat_first_sent
        assert svc._register_test_chat_media(cid, {"path": "sandbox://workspace/clip.mp4"})
        stub.stream_behavior = missing
        stream_ctx = await svc.prepare_test_chat_stream(cid)
        status_events = svc.broker.subscribe()
        stream = svc.stream_test_chat_events(stream_ctx)
        try:
            await anext(status_events)
            assert await asyncio.wait_for(anext(stream), timeout=2) == (
                'event: stream_error\ndata: {"reason":"session_not_found"}\n\n'
            )
            assert db.get_test_chat_session(cid) is None
            assert cid not in svc._test_chat_prompts
            assert cid not in svc._test_chat_first_sent
            assert cid not in svc._test_chat_media
            assert not stub.delete_calls
            assert (await asyncio.wait_for(anext(status_events), timeout=2)).startswith(
                "event: system_updated\n"
            )
        finally:
            await stream.aclose()
            await status_events.aclose()
    finally:
        await svc.shutdown()
        db.close()


@pytest.mark.parametrize(("snapshot", "available"), [
    ({}, False),
    ({"pending": {}, "pending_approvals": "invalid"}, False),
    ({"pending": []}, True),
    ({"pending": {}, "pending_approvals": []}, True),
])
async def test_history_approval_snapshot_availability(tmp_path, monkeypatch, snapshot, available):
    svc, stub, db = _build_service(tmp_path)
    client = MuseClient()

    def call_json(method, **kwargs):
        if method == "chat.history":
            return {"chat_events": stub.events_by_session[kwargs["body"]["session_id"]]}
        assert method == "egress.approvals"
        return snapshot

    gateway = SimpleNamespace(call_json=call_json, close=lambda: None)
    monkeypatch.setattr(client, "_connect_gateway", lambda *_args, **_kwargs: gateway)
    monkeypatch.setattr(
        stub, "fetch_test_history_with_approvals_sync", client.fetch_test_history_with_approvals_sync
    )

    try:
        acc = await svc.create_account(AccountCreate(
            name="Approval Chat", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True
        ))
        await svc.probe_account(acc.id)
        chat = await svc.create_test_chat(acc.id)
        await svc.send_test_chat_message(chat.chat_id, "hello")
        history = await svc.get_test_chat_history(chat.chat_id)
        assert history.approvals_available is available
        assert history.pending_approvals == []
        assert [msg.text for msg in history.messages] == ["hello", "reply:hello"]
    finally:
        await svc.shutdown()
        db.close()


async def test_auto_wake_within_budget_and_delivery_unknown_never_replays(tmp_path, monkeypatch):
    async def fast_sleep(_secs):
        return None

    monkeypatch.setattr(asyncio, "sleep", fast_sleep)
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="WakeChat", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True)
        )
        await svc.probe_account(acc.id)
        orig_last_alive = db.get_account(acc.id)["last_alive_at"]
        orig_events = len(db.list_events(acc.id, limit=200))

        # 1st attempt to start_test_session hits WS 502 (VM hibernated), wake_vm runs, 2nd succeeds
        start_attempts = 0

        def flaky_start(vm_id, title, timeout):
            nonlocal start_attempts
            start_attempts += 1
            if start_attempts == 1:
                raise GatewayWakeNeededError("Refused WebSocket upgrade: 502")
            sid = "sess-woke"
            stub.events_by_session[sid] = []
            return sid

        stub.start_behavior = flaky_start
        hatch_before_wake = stub.hatch_calls
        tc = await svc.create_test_chat(acc.id)
        res = await svc.send_test_chat_message(tc.chat_id, "ping after sleep")
        assert res.status == "sent"
        assert res.woke_vm is True
        assert res.wake_ms is not None and res.wake_ms >= 0
        assert len(stub.wake_calls) == 1
        # Cached hatch_token is reused during wake without redundant auth/hatch calls
        assert stub.hatch_calls == hatch_before_wake
        # Health timestamps & account_events remain probe-owned
        assert db.get_account(acc.id)["last_alive_at"] == orig_last_alive
        assert len(db.list_events(acc.id, limit=200)) == orig_events

        # If GatewayUpgradeAuthError happens inside wake retry loop, refreshes token once and recovers
        tc_auth = await svc.create_test_chat(acc.id)
        auth_wake_attempts = 0

        def wake_then_auth_err(vm_id, title, timeout):
            nonlocal auth_wake_attempts
            auth_wake_attempts += 1
            if auth_wake_attempts == 1:
                raise GatewayWakeNeededError("Refused WebSocket upgrade: 502")
            if auth_wake_attempts == 2:
                raise GatewayUpgradeAuthError("401 stale hatch")
            sid = "sess-wake-auth-ok"
            stub.events_by_session[sid] = []
            return sid

        stub.start_behavior = wake_then_auth_err
        res_auth = await svc.send_test_chat_message(tc_auth.chat_id, "wake + auth retry")
        assert res_auth.status == "sent"
        assert res_auth.woke_vm is True
        assert stub.hatch_calls == hatch_before_wake + 1
        stub.start_behavior = None

        # 400 "message rejected" TransientGatewayError must NOT trigger token refresh + second send
        send_count_before_rej = len(stub.send_calls)
        stub.send_behavior = lambda *_a: (_ for _ in ()).throw(TransientGatewayError("message rejected"))
        with pytest.raises(TransientGatewayError):
            await svc.send_test_chat_message(tc.chat_id, "rejected msg")
        assert len(stub.send_calls) == send_count_before_rej + 1

        # SendDeliveryUnknownError returns delivery_unknown WITHOUT replaying chat.stream
        send_count_before = len(stub.send_calls)
        stub.send_behavior = lambda *_a: (_ for _ in ()).throw(SendDeliveryUnknownError("reset"))
        res2 = await svc.send_test_chat_message(tc.chat_id, "ambiguous msg")
        assert res2.status == "delivery_unknown"
        assert len(stub.send_calls) == send_count_before + 1
    finally:
        await svc.shutdown()
        db.close()


async def test_close_race_during_session_start_triggers_immediate_cleanup(tmp_path):
    svc, stub, db = _build_service(tmp_path)
    try:
        acc = await svc.create_account(
            AccountCreate(name="RaceAcc", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True)
        )
        await svc.probe_account(acc.id)
        tc = await svc.create_test_chat(acc.id)

        start_entered = asyncio.Event()
        release_start = asyncio.Event()

        async def blocking_run_io(fn, *args, **kwargs):
            if fn == stub.start_test_session_sync:
                start_entered.set()
                await release_start.wait()
            return fn(*args, **kwargs)

        svc._run_io = blocking_run_io  # type: ignore[method-assign]

        send_task = asyncio.create_task(svc.send_test_chat_message(tc.chat_id, "hello"))
        await start_entered.wait()

        # Close arrives while session.start is in flight -> non-blocking transition to closing_starting
        close_res = await asyncio.wait_for(svc.close_test_chat(tc.chat_id), timeout=0.5)
        assert close_res.deleted is False
        assert close_res.state == _TestChatState.CLOSING_STARTING.value
        assert close_res.pending_cleanup is True

        # Unblock session.start -> send_task persists ID, sees closing_starting, immediately deletes remotely!
        release_start.set()
        with pytest.raises(_TestChatInvalidStateError):
            await send_task

        assert len(stub.delete_calls) == 1
        assert stub.delete_calls[0][1] == "sess-1"
        assert db.get_test_chat_session(tc.chat_id) is None
    finally:
        await svc.shutdown()
        db.close()


async def test_startup_recovery_sweeper_and_delete_account_restrict(tmp_path):
    svc, stub, db = _build_service(tmp_path, idle_ttl=60)
    try:
        acc = await svc.create_account(
            AccountCreate(name="SweepAcc", cookies="hatch_sess=s1", vm_id="vm-tc", skip_live_check=True)
        )
        await svc.probe_account(acc.id)

        # Seed rows simulating crash recovery states
        now = time.time()
        db.create_test_chat_session(
            {
                "chat_id": "tc-new",
                "account_id": acc.id,
                "vm_id": "vm-tc",
                "state": "new",
                "last_activity_at": now,
                "expires_at": now + 60,
            }
        )
        db.create_test_chat_session(
            {
                "chat_id": "tc-start-no-id",
                "account_id": acc.id,
                "vm_id": "vm-tc",
                "state": "starting",
                "last_activity_at": now,
                "expires_at": now + 60,
            }
        )
        db.create_test_chat_session(
            {
                "chat_id": "tc-start-with-id",
                "account_id": acc.id,
                "vm_id": "vm-tc",
                "muse_session_id": "sess-orphan",
                "state": "closing_starting",
                "last_activity_at": now,
                "expires_at": now + 60,
            }
        )
        db.create_test_chat_session(
            {
                "chat_id": "tc-active-orphan",
                "account_id": acc.id,
                "vm_id": "vm-tc",
                "muse_session_id": "sess-active-orphan",
                "state": "active",
                "last_activity_at": now,
                "expires_at": now + 60,
            }
        )
        rec = svc.startup_recover_test_chats()
        assert rec == {"deleted_new": 1, "marked_start_unknown": 1, "recovered_closing": 2}
        assert db.get_test_chat_session("tc-new") is None
        assert db.get_test_chat_session("tc-start-no-id")["state"] == "start_unknown"
        assert db.get_test_chat_session("tc-start-with-id")["state"] == "closing"
        assert db.get_test_chat_session("tc-active-orphan")["state"] == "closing"

        # Dismiss start_unknown via force=True, then test sweeper on expired active + closing
        with pytest.raises(_TestChatInvalidStateError, match="creation is unconfirmed"):
            await svc.get_test_chat_history("tc-start-no-id")
        pending = await svc.close_test_chat("tc-start-no-id")
        assert not pending.deleted and pending.state == "start_unknown"
        dismissed = await svc.close_test_chat("tc-start-no-id", force_dismiss_unknown=True)
        assert dismissed.deleted is True

        # Active session expires -> sweeper transitions & deletes on Muse
        tc_act = await svc.create_test_chat(acc.id)
        await svc.send_test_chat_message(tc_act.chat_id, "hi")
        sweep_now = time.time() + 1.0
        db.update_test_chat_session(tc_act.chat_id, {"expires_at": sweep_now - 5})
        cleaned = await svc.sweep_test_chat_sessions(now=sweep_now)
        assert cleaned == 3  # tc-start-with-id + tc-active-orphan + tc_act
        assert db.count_pending_test_chat_cleanups() == 0

        # The sweeper can recover a stale close using a persisted ID only.
        for cid, sid in (("tc-stale-known", "sess-stale"), ("tc-stale-unknown", None)):
            db.create_test_chat_session({
                "chat_id": cid,
                "account_id": acc.id,
                "vm_id": "vm-tc",
                "muse_session_id": sid,
                "state": "closing_starting",
                "last_activity_at": now - 61,
                "expires_at": now - 1,
            })
        remote_deletes = len(stub.delete_calls)
        assert await svc.sweep_test_chat_sessions(now=sweep_now) == 1
        assert db.get_test_chat_session("tc-stale-known") is None
        assert [call[1] for call in stub.delete_calls[remote_deletes:]] == ["sess-stale"]
        retry = await svc.close_test_chat("tc-stale-unknown")
        assert not retry.deleted and retry.state == "start_unknown"
        assert len(stub.delete_calls) == remote_deletes + 1
        assert (await svc.close_test_chat("tc-stale-unknown", force_dismiss_unknown=True)).deleted

        # CookieExpiredError parks cleanup, update_cookie resets & sweeper finishes cleanup
        tc_parked = await svc.create_test_chat(acc.id)
        await svc.send_test_chat_message(tc_parked.chat_id, "parked")
        stub.delete_behavior = lambda *_a: (_ for _ in ()).throw(CookieExpiredError("401 expired"))
        parked_res = await svc.close_test_chat(tc_parked.chat_id)
        assert parked_res.deleted is False
        assert parked_res.error_code == "COOKIE_EXPIRED"
        assert db.get_test_chat_session(tc_parked.chat_id)["next_cleanup_at"] is not None

        stub.delete_behavior = None
        await svc.update_cookie(acc.id, "hatch_sess=refreshed", skip_live_check=True)
        assert await svc.sweep_test_chat_sessions(now=time.time() + 1.0) == 1
        assert db.count_pending_test_chat_cleanups() == 0
        await svc.probe_account(acc.id)

        # ON DELETE RESTRICT protection: if remote delete fails, delete_account raises _TestChatCleanupPendingError
        tc_locked = await svc.create_test_chat(acc.id)
        await svc.send_test_chat_message(tc_locked.chat_id, "stay")
        stub.delete_behavior = lambda *_a: (_ for _ in ()).throw(TransientGatewayError("503 down"))
        with pytest.raises(_TestChatCleanupPendingError):
            await svc.delete_account(acc.id)
        assert db.get_account(acc.id) is not None  # account & cookies preserved!

        # DB foreign key ON DELETE RESTRICT also enforces at SQLite layer directly
        with pytest.raises(sqlite3.IntegrityError):
            db.delete_account(acc.id)

        # Once remote delete recovers, delete_account succeeds cleanly
        stub.delete_behavior = None
        assert await svc.delete_account(acc.id) is True
    finally:
        await svc.shutdown()
        db.close()


def test_end_to_end_test_chat_api_and_ui_smoke(tmp_path):
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=generate_master_key(),
        WARDEN_DB_PATH=str(tmp_path / "api_tc.db"),
        WARDEN_AUTH_MODE="none",
    )
    stub = StubChatClient()
    app = create_app(settings=settings, client_override=stub, enable_scheduler=False)

    with TestClient(app) as client:
        ui = client.get("/")
        assert ui.status_code == 200
        assert ui.headers.get("cache-control") == "no-cache, must-revalidate"
        assert "/static/styles.css?v=12" in ui.text
        assert "/static/app.js?v=12" in ui.text
        assert "Test Chat" in ui.text
        assert "End &amp; Delete" in ui.text
        assert '@click="endTestChat()">Retry Delete' in ui.text
        assert 'x-show="chatState.cleanupDeferredState === \'start_unknown\'"' in ui.text
        assert '@click="endTestChat(true)"' in ui.text
        assert "Force Dismiss" in ui.text
        assert "Approval required" in ui.text
        assert "Allow once" in ui.text
        assert "chat-timeline" in ui.text
        assert "toggleChatTimeline()" in ui.text
        assert ':key="item.media_id"' in ui.text
        assert ui.text.count(":key=\"'acc-' + acc.id\"") == 2
        assert 'x-show="chatState.sessionExpired"' in ui.text
        assert '@click="resetChatState(chatState.accountId, true)">Start New Chat' in ui.text
        assert ':disabled="!chatActive || !chatState.chatId || chatState.pollInFlight"' in ui.text
        assert "x-html" not in ui.text
        for name in ("Add", "Bulk", "Cookie"):
            assert f'@click.self="close{name}Modal()"' in ui.text
            assert f'@click="close{name}Modal()"' in ui.text
        for decision in ("allow_once", "deny"):
            assert f"""(ap.decision_options || []).includes('{decision}')""" in ui.text
        assert "chat-reactions" in ui.text
        assert "chat-media-wrap" in ui.text
        assert "loadChatMediaBlob" in ui.text
        assert ':disabled="!chatActive || isMediaLoading(item.media_id)"' in ui.text
        assert ':disabled="chatState.mediaBlobs[item.media_id]?.loading"' not in ui.text
        assert 'class="chat-text-body"' in ui.text
        assert ':disabled="isBusy(acc.id)"' in ui.text
        assert "cdn.jsdelivr.net" not in ui.text

        css_res = client.get("/static/styles.css")
        assert css_res.status_code == 200
        assert css_res.headers.get("cache-control") == "no-cache, must-revalidate"
        js_res = client.get("/static/app.js")
        assert js_res.status_code == 200
        assert js_res.headers.get("cache-control") == "no-cache, must-revalidate"
        assert "toggleChatTimeline()" in js_res.text
        assert "requestAnimationFrame(" in js_res.text
        assert "this.traceSeq += 1" in js_res.text
        assert "${now}-${steps.length + 1}" not in js_res.text

        acc = client.post(
            "/api/accounts",
            json={"name": "Muse TC", "cookies": "hatch_sess=valid_cookie"},
        ).json()

        # Non-ALIVE returns 409
        r_conflict = client.post("/api/test-chat", json={"account_id": acc["id"]})
        assert r_conflict.status_code == 409
        assert r_conflict.headers.get("cache-control") == "no-store"

        # Probe -> ALIVE -> create Test Chat -> send -> history -> delete
        assert client.post(f"/api/accounts/{acc['id']}/probe").json()["status"] == "ALIVE"

        c_res = client.post("/api/test-chat", json={"account_id": acc["id"]})
        assert c_res.status_code == 201
        assert c_res.headers.get("cache-control") == "no-store"
        chat_id = c_res.json()["chat_id"]

        s_res = client.post(
            f"/api/test-chat/{chat_id}/messages",
            json={"text": "ping?", "instructions": "Reply short"},
        )
        assert s_res.status_code == 202
        assert s_res.headers.get("cache-control") == "no-store"
        assert s_res.json()["status"] == "sent"
        assert s_res.json()["instructions_applied"] is True

        h_res = client.get(f"/api/test-chat/{chat_id}/history")
        assert h_res.status_code == 200
        assert h_res.headers.get("cache-control") == "no-store"
        msgs = h_res.json()["messages"]
        assert [m["text"] for m in msgs] == [
            "ping?",
            "reply:[Session Instructions]\nReply short\n[/Session Instructions]\n\nping?",
        ]

        # 422 validation error on /messages must not echo submitted content and must set no-store
        bad_len = client.post(
            f"/api/test-chat/{chat_id}/messages",
            json={"text": "SECRET_OVERSIZED_" + ("x" * 8001)},
        )
        assert bad_len.status_code == 422
        assert bad_len.headers.get("cache-control") == "no-store"
        assert "SECRET_OVERSIZED" not in bad_len.text

        # Pending approvals appear in /history and /approvals/{id}/decide handles them securely
        stub.approvals_by_session["sess-1"] = [
            {
                "approval_id": "ap-ui-1",
                "action_label": "Upload file",
                "display_name": "Muse storage",
                "reason": "SECRET_APPROVAL_REASON",
                "preview": "File: demo.mp4",
                "decision_options": ["allow_once", "deny"],
            }
        ]
        h_ap = client.get(f"/api/test-chat/{chat_id}/history")
        assert h_ap.status_code == 200
        assert h_ap.headers.get("cache-control") == "no-store"
        assert len(h_ap.json()["pending_approvals"]) == 1
        assert h_ap.json()["pending_approvals"][0]["approval_id"] == "ap-ui-1"
        assert h_ap.json()["approvals_available"] is True
        saved = stub.approvals_by_session["sess-1"]
        stub.approvals_by_session["sess-1"] = None
        unavailable = client.get(f"/api/test-chat/{chat_id}/history").json()
        assert unavailable["approvals_available"] is False
        assert unavailable["pending_approvals"] == []
        assert unavailable["messages"] == msgs
        stub.approvals_by_session["sess-1"] = saved

        # Invalid decision rejected cleanly with sanitized 422 + no-store
        bad_dec = client.post(
            f"/api/test-chat/{chat_id}/approvals/ap-ui-1/decide",
            json={"decision": "allow_always"},
        )
        assert bad_dec.status_code == 422
        assert bad_dec.headers.get("cache-control") == "no-store"
        assert "allow_always" not in bad_dec.text

        # Unknown / cross-session approval returns 404 + no-store
        miss_dec = client.post(
            f"/api/test-chat/{chat_id}/approvals/ap-missing/decide",
            json={"decision": "allow_once"},
        )
        assert miss_dec.status_code == 404
        assert miss_dec.json()["detail"] == "Approval no longer pending"
        assert miss_dec.headers["x-test-chat-error"] == "approval_not_pending"
        missing_chat = client.post("/api/test-chat/missing/approvals/ap-missing/decide", json={"decision": "deny"})
        assert missing_chat.status_code == 404
        assert missing_chat.json()["detail"] == "Test chat or account not found"
        assert miss_dec.headers.get("cache-control") == "no-store"

        # Valid decision succeeds with no-store, clears pending approval, zero SQLite approval persistence
        ok_dec = client.post(
            f"/api/test-chat/{chat_id}/approvals/ap-ui-1/decide",
            json={"decision": "allow_once"},
        )
        assert ok_dec.status_code == 200
        assert ok_dec.headers.get("cache-control") == "no-store"
        assert ok_dec.json()["ok"] is True
        assert app.state.db.get_test_chat_session(chat_id) is not None
        assert "SECRET_APPROVAL_REASON" not in json.dumps(app.state.db.get_test_chat_session(chat_id))
        assert client.get(f"/api/test-chat/{chat_id}/history").json()["pending_approvals"] == []

        # Live SSE stream endpoint delivers normalized activity, tool, text_delta, reactions and sets no-store
        stub.stream_events = [
            ("activity", {"code": "thinking", "text": "Thinking", "emoji": None, "detail": "", "ts_ms": 1001}),
            ("tool", {"phase": "start", "tool_id": "t1", "name": "search", "summary": "Searching", "status": "running", "ts_ms": 1002}),
            ("text_delta", {"message_id": "m-live", "seq": 10, "text": "Hello ", "ts_ms": 1003}),
            ("reactions", {"message_id": "u-1", "reactions": ["🫶"], "ts_ms": 1004}),
            ("text_done", {"message_id": "m-live", "seq": 10, "status": "completed", "text": "Hello world", "ts_ms": 1005}),
        ]
        with client.stream("GET", f"/api/test-chat/{chat_id}/stream?after_seq=1") as s_resp:
            assert s_resp.status_code == 200
            assert s_resp.headers.get("cache-control") == "no-store"
            assert s_resp.headers.get("x-accel-buffering") == "no"
            sse_body = s_resp.read().decode("utf-8")
        assert "event: stream_ready" in sse_body
        assert "event: activity" in sse_body
        assert "event: tool" in sse_body
        assert "event: text_delta" in sse_body
        assert "event: reactions" in sse_body
        assert "event: stream_end" in sse_body

        # Unknown chat_id stream returns 404 with no-store
        miss_stream = client.get("/api/test-chat/tc-nonexistent/stream")
        assert miss_stream.status_code == 404
        assert miss_stream.headers.get("cache-control") == "no-store"

        # Inline sandbox media (image, video, audio) + clickable Link Cards (with XSS URI stripped)
        stub.media_by_ref = {
            "sandbox://workspace/chart.png": ("image/png", b"\x89PNG\r\n\x1a\nIMG"),
            "sandbox://workspace/clip.mp4": ("video/mp4", b"\x00\x00\x00 ftypMP4"),
            "sandbox://workspace/voice.mp3": ("audio/mpeg", b"ID3AUDIOBYTES"),
        }
        stub.events_by_session["sess-1"].extend(
            [
                {
                    "seq": 50,
                    "event_name": "delta.presentation",
                    "payload": {
                        "role": "assistant",
                        "message_id": "p-media-1",
                        "kind": "image",
                        "data": {
                            "images": [
                                {"path": "sandbox://workspace/chart.png", "label": "chart.png", "mime": "image/png", "byte_len": 11},
                            ],
                            "videos": [
                                {"path": "sandbox://workspace/clip.mp4", "label": "video bất kì", "mime": "video/mp4", "byte_len": 15},
                            ],
                        },
                    },
                },
                {
                    "seq": 51,
                    "event_name": "delta.presentation",
                    "payload": {
                        "role": "assistant",
                        "message_id": "p-media-2",
                        "kind": "file",
                        "data": {
                            "file": {"path": "sandbox://workspace/voice.mp3", "label": "voice.mp3", "mime": "audio/mpeg", "byte_len": 13},
                        },
                    },
                },
                {
                    "seq": 52,
                    "event_name": "delta.presentation",
                    "payload": {
                        "role": "assistant",
                        "message_id": "p-link-ok",
                        "kind": "external_link",
                        "data": {"url": "https://muse.ai/files/u1/demo.mp4"},
                        "display_text": "[Xem video](https://muse.ai/files/u1/demo.mp4)",
                    },
                },
                {
                    "seq": 53,
                    "event_name": "delta.presentation",
                    "payload": {
                        "role": "assistant",
                        "message_id": "p-link-xss",
                        "kind": "external_link",
                        "data": {"url": "javascript:alert(1)"},
                        "display_text": "Unsafe link",
                    },
                },
            ]
        )

        h_media = client.get(f"/api/test-chat/{chat_id}/history")
        assert h_media.status_code == 200
        h_msgs = h_media.json()["messages"]
        all_media = [item for m in h_msgs for item in m.get("media", [])]
        assert [(x["kind"], x["label"]) for x in all_media] == [
            ("image", "chart.png"),
            ("video", "video bất kì"),
            ("audio", "voice.mp3"),
        ]
        all_cards = [c for m in h_msgs for c in m.get("cards", [])]
        assert len(all_cards) == 2
        assert all_cards[0]["url"] == "https://muse.ai/files/u1/demo.mp4"
        assert all_cards[0]["media_kind"] == "video"
        assert all_cards[1]["url"] is None

        # Stream each media type & verify strict security headers + ?download=1 + 404 on unregistered ID
        for item, expected_bytes, expected_ct in (
            (all_media[0], b"\x89PNG\r\n\x1a\nIMG", "image/png"),
            (all_media[1], b"\x00\x00\x00 ftypMP4", "video/mp4"),
            (all_media[2], b"ID3AUDIOBYTES", "audio/mpeg"),
        ):
            r_m = client.get(item["url"])
            assert r_m.status_code == 200
            assert r_m.content == expected_bytes
            assert r_m.headers.get("content-type", "").startswith(expected_ct)
            assert r_m.headers.get("cache-control") == "no-store"
            assert r_m.headers.get("x-content-type-options") == "nosniff"
            assert "sandbox" in (r_m.headers.get("content-security-policy") or "")
            assert r_m.headers.get("content-disposition", "").startswith("inline;")

        r_dl = client.get(all_media[1]["url"] + "?download=1")
        assert r_dl.status_code == 200
        assert r_dl.headers.get("content-disposition", "") == 'attachment; filename="video_b_t_k.mp4"'

        assert client.get(f"/api/test-chat/{chat_id}/media/doesnotexist").status_code == 404

        # When remote delete fails temporarily, DELETE returns 202, GET /history is rejected (409), and system shows pending_cleanup=1
        stub.delete_behavior = lambda *_a: (_ for _ in ()).throw(TransientGatewayError("503"))
        d_pending = client.delete(f"/api/test-chat/{chat_id}")
        assert d_pending.status_code == 202
        assert d_pending.json()["pending_cleanup"] is True
        h_closing = client.get(f"/api/test-chat/{chat_id}/history")
        assert h_closing.status_code == 409
        assert h_closing.headers["x-test-chat-error"] == "session_closed"
        assert h_closing.headers.get("cache-control") == "no-store"
        for suffix, body in (("messages", {"text": "closed"}), ("approvals/ap/decide", {"decision": "deny"})):
            conflict = client.post(f"/api/test-chat/{chat_id}/{suffix}", json=body)
            assert conflict.status_code == 409
            assert conflict.headers["x-test-chat-error"] == "session_closed"
        assert client.get("/api/system").json()["test_chat_pending_cleanup"] == 1
        assert client.delete(f"/api/accounts/{acc['id']}").status_code == 409

        # When remote delete recovers, DELETE returns 200 and pending count returns to 0 + RAM media wiped
        stub.delete_behavior = None
        d_ok = client.delete(f"/api/test-chat/{chat_id}")
        assert d_ok.status_code == 200
        assert d_ok.json()["deleted"] is True
        assert client.get("/api/system").json()["test_chat_pending_cleanup"] == 0
        assert app.state.service._test_chat_media == {}
        assert client.get(all_media[0]["url"]).status_code == 404
        assert client.post(f"/api/test-chat/{chat_id}/messages", json={"text": "expired"}).status_code == 404
        assert client.get(f"/api/test-chat/{chat_id}/history").status_code == 404

        def unknown_start(*_args):
            raise SessionStartUnknownError("start timed out")

        stub.start_behavior = unknown_start
        unknown_url = "/api/test-chat/" + client.post(
            "/api/test-chat", json={"account_id": acc["id"]}
        ).json()["chat_id"]
        remote_deletes = list(stub.delete_calls)
        assert client.post(f"{unknown_url}/messages", json={"text": "unknown"}).status_code == 502
        retry = client.delete(unknown_url)
        assert retry.status_code == 202
        assert retry.json()["state"] == "start_unknown"
        dismissed = client.delete(f"{unknown_url}?force_dismiss_unknown=true")
        assert dismissed.status_code == 200
        assert dismissed.json()["deleted"] is True
        assert client.get(f"{unknown_url}/history").status_code == 404
        assert stub.delete_calls == remote_deletes
