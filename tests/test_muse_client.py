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
