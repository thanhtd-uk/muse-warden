import pytest

from muse_cli.gateway import GatewayError

from muse_warden import muse_client
from muse_warden.muse_client import (
    BearerRejectedError,
    CookieExpiredError,
    GatewayTimeoutError,
    GatewayWakeNeededError,
    MuseClient,
    RateLimitError,
    TransientGatewayError,
    VmSleepingError,
    VoiceJoinRejectedError,
    VoiceProtocolError,
)


class _FakeResp:
    def __init__(self, status_code, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text or ("" if json_data is None else "{}")
        self.headers = headers or {}

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


def test_status_classification_and_proxy_and_wake_headers(monkeypatch):
    captured = []

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, **kwargs):
            captured.append(("POST", url, self.kwargs, kwargs))
            return fake_queue.pop(0)

        def get(self, url, **kwargs):
            captured.append(("GET", url, self.kwargs, kwargs))
            return fake_queue.pop(0)

    fake_queue = [
        _FakeResp(401, text="unauthorized"),
        _FakeResp(429, text="slow down", headers={"Retry-After": "42"}),
        _FakeResp(503, text="bad gateway"),
        _FakeResp(200, json_data={"status": "unavailable"}),
        _FakeResp(200, json_data={"ok": True}),
    ]
    monkeypatch.setattr(muse_client.rq, "Session", FakeSession)

    client = MuseClient(proxy_url="http://127.0.0.1:8888")

    # 401 -> CookieExpiredError
    with pytest.raises(CookieExpiredError):
        client.fetch_access_token("hatch_sess=x")

    # 429 -> RateLimitError with Retry-After
    with pytest.raises(RateLimitError) as rl:
        client.fetch_access_token("hatch_sess=x")
    assert rl.value.retry_after_sec == 42.0

    # 503 -> TransientGatewayError (NEVER CookieExpiredError!)
    with pytest.raises(TransientGatewayError):
        client.fetch_access_token("hatch_sess=x")

    # 200 unavailable -> VmSleepingError
    with pytest.raises(VmSleepingError):
        client.fetch_session_info("hatch_sess=x")

    # wake_vm passes Authorization Bearer access_token and forwards WARDEN_PROXY_URL
    res = client.wake_vm("hatch_sess=x", access_token="at_123", vm_id="vm-9", retry_count=1)
    assert res == {"ok": True}
    method, url, sess_kw, req_kw = captured[-1]
    assert method == "POST"
    assert url == "https://muse.ai/api/hatch/vm/wake"
    assert sess_kw["proxies"] == {
        "http": "http://127.0.0.1:8888",
        "https": "http://127.0.0.1:8888",
    }
    assert req_kw["headers"]["Authorization"] == "Bearer at_123"
    assert req_kw["json"] == {"vm_id": "vm-9", "retry_count": 1}


def test_bearer_401_and_gateway_errors_and_timeouts(monkeypatch):
    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, _url, **_kwargs):
            return _FakeResp(401, text="stale bearer")

    monkeypatch.setattr(muse_client.rq, "Session", FakeSession)
    client = MuseClient()

    # Bearer-authenticated endpoints raise BearerRejectedError, NOT CookieExpiredError
    with pytest.raises(BearerRejectedError):
        client.fetch_hatch_token("hatch_sess=x", access_token="old_at", vm_id="vm-1")
    with pytest.raises(BearerRejectedError):
        client.wake_vm("hatch_sess=x", access_token="old_at", vm_id="vm-1")

    # GatewayError 503/-1 must raise TransientGatewayError (NOT VmSleepingError)
    class FakeGwErr:
        def __init__(self, *_a, **_kw):
            pass

        def call_json(self, *_a, **_kw):
            raise GatewayError(503, "upstream 503")

        def close(self):
            pass

    monkeypatch.setattr(muse_client, "Gateway", FakeGwErr)
    with pytest.raises(TransientGatewayError) as err_503:
        client.probe_gateway("hatch_sess=x", "vm-1", "at", "ht")
    assert not isinstance(err_503.value, VmSleepingError)

    # Timeout during Gateway connect or vm.health raises GatewayTimeoutError (TransientGatewayError)
    class FakeGwTimeout:
        def __init__(self, *_a, **_kw):
            raise TimeoutError("connect timed out")

    monkeypatch.setattr(muse_client, "Gateway", FakeGwTimeout)
    with pytest.raises(GatewayTimeoutError):
        client.probe_gateway("hatch_sess=x", "vm-1", "at", "ht")


def test_session_200_error_without_vm_id_is_transient_not_sleeping(monkeypatch):
    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, _url, **_kwargs):
            return queue.pop(0)

    queue = [
        _FakeResp(200, json_data={"error": "internal_server_error"}),
        _FakeResp(200, json_data={"status": "unavailable", "vm_resolution_issue": {"kind": "retryable"}}),
    ]
    monkeypatch.setattr(muse_client.rq, "Session", FakeSession)
    client = MuseClient()

    with pytest.raises(TransientGatewayError) as err_200:
        client.fetch_session_info("hatch_sess=x")
    assert not isinstance(err_200.value, VmSleepingError)

    with pytest.raises(VmSleepingError):
        client.fetch_session_info("hatch_sess=x")


def test_ws_upgrade_502_maps_to_gateway_wake_needed_error(monkeypatch):
    class FakeGw502:
        def __init__(self, *_a, **_kw):
            raise RuntimeError("Failed to perform, curl: (22) Refused WebSocket upgrade: 502.")

    monkeypatch.setattr(muse_client, "Gateway", FakeGw502)
    client = MuseClient()
    with pytest.raises(GatewayWakeNeededError):
        client.probe_gateway("hatch_sess=x", "vm-1", "at", "ht")


def test_proxy_wss_modes_always_hybrid_direct(monkeypatch):
    calls = []

    class FakeWardenGw:
        def __init__(self, *, vm_id, hatch_token, proxy_url=None, timeout=20.0):
            mode_tag = ("proxied", proxy_url) if proxy_url else ("direct", None)
            calls.append((mode_tag[0], mode_tag[1], timeout))
            if not proxy_url and direct_exc is not None:
                raise direct_exc

        def call_json(self, method, **_kw):
            return {"ok": method}

        def close(self):
            pass

    monkeypatch.setattr(muse_client, "Gateway", FakeWardenGw)

    # Default mode is hybrid
    assert MuseClient(proxy_url="socks5h://warp:1080").proxy_wss_mode == "hybrid"

    # 1. always mode routes WSS through proxy with timeout forwarded
    direct_exc = None
    calls.clear()
    MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="always", gateway_timeout_sec=12.5).probe_gateway(
        "hatch_sess=x", "vm-1", "at", "ht"
    )
    assert calls == [("proxied", "socks5h://warp:1080", 12.5)]

    # 2. direct mode never uses proxy even when proxy_url is set (and still honors timeout)
    calls.clear()
    MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="direct", gateway_timeout_sec=9.0).probe_gateway(
        "hatch_sess=x", "vm-1", "at", "ht"
    )
    assert calls == [("direct", None, 9.0)]

    # 3. hybrid mode stays direct when direct succeeds
    calls.clear()
    MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="hybrid").probe_gateway(
        "hatch_sess=x", "vm-1", "at", "ht"
    )
    assert calls == [("direct", None, 20.0)]

    # 4. hybrid mode falls back to proxy on WS 401 upgrade rejection
    calls.clear()
    direct_exc = RuntimeError("Failed to perform, curl: (22) Refused WebSocket upgrade: 401.")
    MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="hybrid").probe_gateway(
        "hatch_sess=x", "vm-1", "at", "ht"
    )
    assert calls == [("direct", None, 20.0), ("proxied", "socks5h://warp:1080", 20.0)]

    # 5. hybrid mode does NOT fall back on WS 502 (VM sleeping)
    calls.clear()
    direct_exc = RuntimeError("Failed to perform, curl: (22) Refused WebSocket upgrade: 502.")
    with pytest.raises(GatewayWakeNeededError):
        MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="hybrid").probe_gateway(
            "hatch_sess=x", "vm-1", "at", "ht"
        )
    assert calls == [("direct", None, 20.0)]


def test_proxied_gateway_forwards_proxy_to_websocket_and_sanitize_error_redacts_creds(monkeypatch):
    from muse_warden.crypto import sanitize_error

    connect_calls = []

    class FakeWS:
        def connect(self, url, **kwargs):
            connect_calls.append((url, kwargs))
            raise RuntimeError("connect failed via socks5h://alice:s3cr3t@warp:1080")

        def close(self):
            pass

    monkeypatch.setattr(muse_client, "WebSocket", FakeWS)
    client = MuseClient(proxy_url="socks5h://alice:s3cr3t@warp:1080", proxy_wss_mode="always")
    with pytest.raises(TransientGatewayError) as exc_info:
        client.probe_gateway("hatch_sess=x", "vm-1", "at", "ht")

    assert len(connect_calls) == 1
    assert "app_id=hatch-web" in connect_calls[0][0]
    assert connect_calls[0][1]["proxy"] == "socks5h://alice:s3cr3t@warp:1080"
    assert connect_calls[0][1]["verify"] is True
    assert "s3cr3t" not in str(exc_info.value)
    assert "[REDACTED]@" in str(exc_info.value)
    assert (
        sanitize_error("proxy http://user:pw123@1.2.3.4:8080 error")
        == "proxy http://[REDACTED]@1.2.3.4:8080 error"
    )


def test_open_gateway_maps_gateway_error_502_and_401_hybrid_fallback(monkeypatch):
    from curl_cffi import CurlECode, CurlOpt
    from curl_cffi.requests.exceptions import CurlError
    from muse_cli import gateway as upstream_gw

    calls = []

    class FakeDirectGw502:
        def __init__(self, *, vm_id, hatch_token, proxy_url=None, timeout=20.0):
            raise GatewayError(502, {"error": "sleeping"})

    monkeypatch.setattr(muse_client, "Gateway", FakeDirectGw502)
    with pytest.raises(GatewayWakeNeededError):
        MuseClient().probe_gateway("hatch_sess=x", "vm-1", "at", "ht")

    class FakeWardenGw401Fallback:
        def __init__(self, *, vm_id, hatch_token, proxy_url=None, timeout=20.0):
            if not proxy_url:
                calls.append(("direct_401", timeout))
                raise GatewayError(401, {"error": "rejected"})
            calls.append(("proxied_ok", proxy_url, timeout))

        def call_json(self, method, **_kw):
            return {"ok": method}

        def close(self):
            pass

    monkeypatch.setattr(muse_client, "Gateway", FakeWardenGw401Fallback)
    res = MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="hybrid", gateway_timeout_sec=11.0).probe_gateway(
        "hatch_sess=x", "vm-1", "at", "ht"
    )
    assert res["health"] == {"ok": "chat.unread_count"}
    assert calls == [("direct_401", 11.0), ("proxied_ok", "socks5h://warp:1080", 11.0)]

    # Restore real _WardenGateway and prove direct WS 502 NEVER triggers upstream wake_vm
    # and respects explicit timeout
    monkeypatch.undo()
    wake_called = []
    monkeypatch.setattr(upstream_gw, "wake_vm", lambda *_a, **_kw: wake_called.append(True))

    observed_timeout = []

    class FakeWS502:
        def connect(self, url, **kwargs):
            observed_timeout.append(kwargs.get("timeout"))
            hdr_fn = kwargs["curl_options"][CurlOpt.HEADERFUNCTION]
            hdr_fn(b"HTTP/1.1 502 Bad Gateway\r\n")
            raise CurlError("upgrade failed", code=CurlECode.HTTP_RETURNED_ERROR)

        def close(self):
            pass

    monkeypatch.setattr(muse_client, "WebSocket", FakeWS502)
    with pytest.raises(GatewayWakeNeededError):
        MuseClient(gateway_timeout_sec=7.5).probe_gateway("hatch_sess=x", "vm-1", "at", "ht")
    assert wake_called == []
    assert observed_timeout and 6.0 <= observed_timeout[0] <= 7.5


def test_voice_proxy_wss_mode_isolates_voice_from_hybrid_probes(monkeypatch):
    from muse_warden.voice_protocol import parse_offer_sdp

    calls = []

    class FakeVoiceGw:
        def __init__(self, *, vm_id, hatch_token, proxy_url=None, timeout=20.0):
            calls.append(("proxied" if proxy_url else "direct", proxy_url))

        def call_json(self, method, **_kw):
            if method == "voice.calls.media_endpoint":
                return {
                    "host": "meta-ai-realtime.facebook.com",
                    "port": 3478,
                    "vip_type": "META_AI",
                    "ip4_address": "57.145.11.131",
                    "enable_media_to_cosmos": True,
                }
            if method == "voice.active_voice":
                return {"voice_id": "v1", "voice_name": "Tenacious Mooring", "source": "stored"}
            if method == "voice.end_call":
                return {"ok": True}
            if method == "session.delete":
                return {"ok": True}
            return {"ok": method}

        def close(self):
            pass

    monkeypatch.setattr(muse_client, "Gateway", FakeVoiceGw)

    # Default voice_proxy_wss_mode is always
    client = MuseClient(proxy_url="socks5h://warp:1080", proxy_wss_mode="hybrid")
    assert client.voice_proxy_wss_mode == "always"

    # Non-voice probe stays direct in hybrid mode
    client.probe_gateway("hatch_sess=x", "vm-1", "at", "ht")
    assert calls == [("direct", None)]

    # All voice GW operations go through proxy immediately
    calls.clear()
    cap = client.fetch_voice_capabilities_sync("hatch_sess=x", "vm-1", "at", "ht")
    assert cap["wss_route"] == "proxy"
    client.end_voice_call_fresh_sync(
        "hatch_sess=x",
        "vm-1",
        "at",
        "ht",
        remote_call_id="c1",
        client_session_id="123",
        started_at=1000.0,
        ended_at=1005.0,
    )
    client.delete_voice_session_fresh_sync("hatch_sess=x", "vm-1", "at", "ht", "side-1")
    assert calls == [
        ("proxied", "socks5h://warp:1080"),
        ("proxied", "socks5h://warp:1080"),
        ("proxied", "socks5h://warp:1080"),
    ]

    # inherit follows proxy_wss_mode (direct when hybrid succeeds)
    calls.clear()
    inherit_client = MuseClient(
        proxy_url="socks5h://warp:1080",
        proxy_wss_mode="hybrid",
        voice_proxy_wss_mode="inherit",
    )
    cap_inherit = inherit_client.fetch_voice_capabilities_sync("hatch_sess=x", "vm-1", "at", "ht")
    assert cap_inherit["wss_route"] == "direct"
    assert calls == [("direct", None)]

    # direct forces direct for voice even if proxy_url is set
    calls.clear()
    direct_voice = MuseClient(
        proxy_url="socks5h://warp:1080",
        proxy_wss_mode="always",
        voice_proxy_wss_mode="direct",
    )
    cap_direct = direct_voice.fetch_voice_capabilities_sync("hatch_sess=x", "vm-1", "at", "ht")
    assert cap_direct["wss_route"] == "direct"
    assert calls == [("direct", None)]

    # Empty proxy_url gracefully falls back to direct even with voice_proxy_wss_mode="always"
    calls.clear()
    no_proxy = MuseClient(proxy_url="", voice_proxy_wss_mode="always")
    cap_noproxy = no_proxy.fetch_voice_capabilities_sync("hatch_sess=x", "vm-1", "at", "ht")
    assert cap_noproxy["wss_route"] == "direct"
    assert calls == [("direct", None)]
    assert callable(parse_offer_sdp)


def test_open_and_join_voice_call_404_deletes_side_chat_and_raises_rejected(monkeypatch):
    from muse_warden.voice_protocol import mint_server_identity, parse_offer_sdp

    ident = mint_server_identity()
    offer_sdp = "\r\n".join(
        [
            "v=0",
            "o=- 1 2 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:cufrag12",
            "a=ice-pwd:clientsecreticepassword1234",
            f"a=fingerprint:sha-256 {ident['fingerprint']}",
            "a=setup:actpass",
            "a=mid:0",
            "a=sendrecv",
            "a=rtcp-mux",
            "a=rtpmap:111 opus/48000/2",
            "a=ssrc:3480338273 cname:browser",
        ]
    )
    offer_info = parse_offer_sdp(offer_sdp)

    rpc_log = []
    join_behavior = {"mode": "404"}

    class FakeJoinGw:
        def __init__(self, *, vm_id, hatch_token, proxy_url=None, timeout=20.0):
            self.proxy_url = proxy_url
            self.closed = False

        def call_json(self, method, **kw):
            rpc_log.append((method, kw))
            if method == "session.start":
                return {"session_id": "side-1"}
            if method == "session.rename":
                return {"ok": True}
            if method == "voice.calls.media_endpoint":
                return {
                    "host": "meta-ai-realtime.facebook.com",
                    "port": 3478,
                    "vip_type": "META_AI",
                    "ip4_address": "57.145.11.131",
                    "enable_media_to_cosmos": True,
                }
            if method == "voice.active_voice":
                return {"voice_id": "v1", "voice_name": "Tenacious Mooring", "source": "stored"}
            if method == "voice.calls.join":
                if join_behavior["mode"] == "404":
                    raise GatewayError(
                        404,
                        '{"ok":false,"error":{"code":"not_found","message":"Not found"}}',
                    )
                if join_behavior["mode"] == "429":
                    raise GatewayError(429, '{"ok":false,"error":{"code":"rate_limited"}}')
                if join_behavior["mode"] == "empty_200":
                    return {}
            if method == "session.delete":
                return {"ok": True}
            return {}

        def close(self):
            self.closed = True

    monkeypatch.setattr(muse_client, "Gateway", FakeJoinGw)
    client = MuseClient(
        proxy_url="socks5h://warp:1080",
        proxy_wss_mode="hybrid",
        voice_proxy_wss_mode="always",
    )

    # 1. JOIN 404 deletes side chat on open GW and raises VoiceJoinRejectedError
    with pytest.raises(VoiceJoinRejectedError) as exc_404:
        client.open_and_join_voice_call_sync(
            "hatch_sess=x",
            "vm-1",
            "at",
            "ht",
            offer_info=offer_info,
            remote_call_id="rc-1",
            client_session_id="1001",
            isolated_session=True,
        )
    assert exc_404.value.status == 404
    assert exc_404.value.error_code == "not_found"
    assert exc_404.value.side_session_deleted is True
    assert exc_404.value.wss_route == "proxy"
    methods = [m for m, _ in rpc_log]
    assert "session.delete" in methods
    assert "voice.end_call" not in methods

    # 2. JOIN 429 deletes side chat and raises RateLimitError(join_not_admitted=True)
    rpc_log.clear()
    join_behavior["mode"] = "429"
    with pytest.raises(RateLimitError) as exc_429:
        client.open_and_join_voice_call_sync(
            "hatch_sess=x",
            "vm-1",
            "at",
            "ht",
            offer_info=offer_info,
            remote_call_id="rc-2",
            client_session_id="1002",
            isolated_session=True,
        )
    assert exc_429.value.join_not_admitted is True
    assert exc_429.value.side_session_deleted is True
    assert exc_429.value.wss_route == "proxy"
    assert "session.delete" in [m for m, _ in rpc_log]

    # 3. Post-200 parse failure raises plain VoiceProtocolError (NOT VoiceJoinRejectedError)
    rpc_log.clear()
    join_behavior["mode"] = "empty_200"
    with pytest.raises(VoiceProtocolError) as exc_200:
        client.open_and_join_voice_call_sync(
            "hatch_sess=x",
            "vm-1",
            "at",
            "ht",
            offer_info=offer_info,
            remote_call_id="rc-3",
            client_session_id="1003",
            isolated_session=True,
        )
    assert not isinstance(exc_200.value, VoiceJoinRejectedError)
