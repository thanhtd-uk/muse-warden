import io
import json
import re
import sqlite3
import time
import zipfile

import pytest
from curl_cffi.requests.headers import Headers
from fastapi.testclient import TestClient

from muse_warden import muse_client
from muse_warden.alerts import AlertNotifier
from muse_warden.api import create_app
from muse_warden.config import Settings
from muse_warden.cookies import DEVICE_COOKIE, ONE_TAP_COOKIE, VML_COOKIE, parse_cookies
from muse_warden.crypto import SecretBox, generate_master_key
from muse_warden.db import Database
from muse_warden.models import AccountCreate, AccountStatus, BulkImportRequest
from muse_warden.muse_client import (
    CookieExpiredError,
    MuseClient,
    OneTapRenewalError,
    RateLimitError,
    TransientGatewayError,
    VmSleepingError,
)
from muse_warden.service import MuseAccountService
from muse_warden.sse import EventBroker


class _FakeResp:
    def __init__(self, status_code, json_data=None, text="", set_cookies=None, extra_headers=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text if text else ("" if json_data is None else json.dumps(json_data))
        pairs = []
        for k, v in (extra_headers or {}).items():
            pairs.append((k, v))
        for sc in (set_cookies or []):
            pairs.append(("Set-Cookie", sc))
        self.headers = Headers(pairs)

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


def test_muse_client_harvests_set_cookie_including_unavailable_session(monkeypatch):
    queue = [
        _FakeResp(
            200,
            json_data={"access_token": "at_1"},
            set_cookies=[
                "hatch_sess=; Max-Age=0; Path=/; Domain=.muse.ai",
                "hatch_sess=rotated_s1; Max-Age=2592000; Path=/; HttpOnly; Secure",
            ],
        ),
        _FakeResp(
            200,
            json_data={"status": "unavailable", "vm_resolution_issue": {"kind": "retryable"}},
            set_cookies=[
                f"{VML_COOKIE}=fresh_vml_48h; Max-Age=172800; Path=/; HttpOnly; Secure",
            ],
        ),
        _FakeResp(
            200,
            json_data={"token": "ht_1"},
            set_cookies=["hatch_sess=rotated_s2; Max-Age=2592000; Path=/"],
        ),
        _FakeResp(
            200,
            json_data={"ok": True},
            set_cookies=[f"{VML_COOKIE}=fresh_vml_wake; Max-Age=172800; Path=/"],
        ),
    ]

    class FakeSession:
        def __init__(self, **_kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, _url, **_kw):
            return queue.pop(0)

        def get(self, _url, **_kw):
            return queue.pop(0)

    monkeypatch.setattr(muse_client.rq, "Session", FakeSession)
    client = MuseClient()

    seen: list[str] = []
    assert client.fetch_access_token("hatch_sess=orig", cookie_sink=seen.extend) == "at_1"
    assert len(seen) == 2

    seen.clear()
    with pytest.raises(VmSleepingError):
        client.fetch_session_info("hatch_sess=rotated_s1", cookie_sink=seen.extend)
    assert any("fresh_vml_48h" in s for s in seen)

    seen.clear()
    assert client.fetch_hatch_token("hatch_sess=rotated_s1", "at_1", "vm-1", cookie_sink=seen.extend) == "ht_1"
    assert any("rotated_s2" in s for s in seen)

    seen.clear()
    assert client.wake_vm("hatch_sess=rotated_s2", "at_1", "vm-1", cookie_sink=seen.extend) == {"ok": True}
    assert any("fresh_vml_wake" in s for s in seen)


def test_muse_client_renew_one_tap_full_handshake_and_errors(monkeypatch):
    calls = []

    class FakeSession:
        def __init__(self, **kw):
            self.kw = kw

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, headers=None, data=None, **kw):
            calls.append((url, dict(headers or {}), data, self.kw, kw))
            if url.endswith("/restart"):
                # Old hatch_sess & hatch_vml must be stripped from login handshake
                assert "hatch_sess=" not in headers["Cookie"]
                assert "hatch_vml=" not in headers["Cookie"]
                assert f"{ONE_TAP_COOKIE}=ot-old" in headers["Cookie"]
                return _FakeResp(
                    201,
                    json_data={"csrf_token": "csrf-xyz", "flow_state": "started"},
                    set_cookies=[
                        "hatch_native_auth_csrf=csrf-cookie; Max-Age=600; Path=/; HttpOnly; Secure",
                        f"{DEVICE_COOKIE}=dev-renewed; Max-Age=2592000; Path=/; SameSite=Strict; HttpOnly; Secure",
                    ],
                )
            if url.endswith("/saved-accounts"):
                assert headers["X-Hatch-CSRF-Token"] == "csrf-xyz"
                assert "hatch_native_auth_csrf=csrf-cookie" in headers["Cookie"]
                return _FakeResp(
                    200,
                    json_data={
                        "saved_accounts": [
                            {
                                "saved_account_id": "pfbid-123",
                                "display_label": "u***@example.com",
                                "one_tap_available": True,
                            }
                        ]
                    },
                )
            if url.endswith("/one-tap-login"):
                assert headers["X-Hatch-CSRF-Token"] == "csrf-xyz"
                body = json.loads(data)
                assert body["saved_account_id"] == "pfbid-123"
                return _FakeResp(
                    200,
                    json_data={"redirect_to": "/"},
                    set_cookies=[
                        "hatch_sess=; Max-Age=0; Path=/; Domain=.muse.ai",
                        "hatch_sess=sess-renewed-30d; Max-Age=2592000; Path=/; HttpOnly; Secure",
                        f"{ONE_TAP_COOKIE}=ot-renewed-90d; Max-Age=7776000; Path=/; SameSite=Strict; HttpOnly; Secure",
                        "hatch_native_auth_csrf=; Max-Age=0; Path=/",
                    ],
                )
            raise AssertionError(f"Unexpected POST {url}")

    monkeypatch.setattr(muse_client.rq, "Session", FakeSession)
    client = MuseClient(proxy_url="socks5h://warp:1080")
    res = client.renew_one_tap(
        {
            "hatch_sess": "sess-old",
            VML_COOKIE: "vml-old",
            ONE_TAP_COOKIE: "ot-old",
            "datr": "d1",
        }
    )
    parsed = res["parsed"]
    assert res["display_label"] == "u***@example.com"
    assert parsed.cookies["hatch_sess"] == "sess-renewed-30d"
    assert parsed.cookies[ONE_TAP_COOKIE] == "ot-renewed-90d"
    assert parsed.cookies[DEVICE_COOKIE] == "dev-renewed"
    assert parsed.cookies["datr"] == "d1"
    assert "hatch_native_auth_csrf" not in parsed.cookies
    assert parsed.has_one_tap is True
    assert parsed.cookies_exp["hatch_sess"] > int(time.time()) + 29 * 86400
    assert parsed.cookies_exp[ONE_TAP_COOKIE] > int(time.time()) + 89 * 86400
    assert calls[0][3]["proxies"]["https"] == "socks5h://warp:1080"
    assert calls[0][4]["allow_redirects"] is False

    # Error classifications: 2FA -> OneTapRenewalError, 429 -> RateLimitError, 503 -> TransientGatewayError
    def _mock_post_seq(resp_list):
        class SeqSess:
            def __init__(self, **_kw):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def post(self, _url, **_kw):
                return resp_list.pop(0)

        monkeypatch.setattr(muse_client.rq, "Session", SeqSess)

    _mock_post_seq(
        [
            _FakeResp(
                201,
                json_data={
                    "csrf_token": "c1",
                    "saved_accounts": [{"saved_account_id": "s1", "one_tap_available": True}],
                },
            ),
            _FakeResp(200, json_data={"registration_state": "two_factor_required"}),
        ]
    )
    with pytest.raises(OneTapRenewalError, match="2FA"):
        client.renew_one_tap({ONE_TAP_COOKIE: "ot-old"})

    _mock_post_seq([_FakeResp(429, text="rate limited", extra_headers={"Retry-After": "12"})])
    with pytest.raises(RateLimitError) as rl:
        client.renew_one_tap({ONE_TAP_COOKIE: "ot-old"})
    assert rl.value.retry_after_sec == 12.0

    _mock_post_seq([_FakeResp(503, text="upstream down")])
    with pytest.raises(TransientGatewayError):
        client.renew_one_tap({ONE_TAP_COOKIE: "ot-old"})


def _build_service(tmp_path, client):
    key = generate_master_key()
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=key,
        WARDEN_DB_PATH=str(tmp_path / "warden.db"),
        WARDEN_AUTH_MODE="none",
    )
    db = Database(settings.warden_db_path)
    box = SecretBox(key)
    svc = MuseAccountService(settings, db, box, client, AlertNotifier(), EventBroker())
    return svc, db, box


async def test_service_reactive_401_self_healing_and_proactive_and_periodic_session(tmp_path):
    class SmartClient:
        supports_cookie_harvest = True

        def __init__(self):
            self.onetap_calls = 0
            self.session_calls = 0
            self.fail_proactive_transient = False

        def fetch_access_token(self, cookies, timeout=None, *, cookie_sink=None):
            if "hatch_sess=expired_7d" in cookies:
                raise CookieExpiredError('auth/check HTTP 401: {"type":"hatchAdmissionInvalidated"}')
            return "at_fresh"

        def fetch_session_info(self, cookies, timeout=None, *, cookie_sink=None):
            self.session_calls += 1
            if cookie_sink is not None:
                cookie_sink(
                    [
                        f"{VML_COOKIE}=vml_rotated_{self.session_calls}; Max-Age=172800; Path=/",
                        "hatch_sess=sess_rotated_by_session; Max-Age=2592000; Path=/",
                    ]
                )
            return {"vm_id": "vm-heal-1"}

        def fetch_hatch_token(self, cookies, access_token, vm_id, timeout=None, *, cookie_sink=None):
            return "ht_fresh"

        def wake_vm(self, cookies, access_token, vm_id, retry_count=0, timeout=None, *, cookie_sink=None):
            return {"ok": True}

        def probe_gateway(self, cookies, vm_id, access_token, hatch_token, fetch_identity=False):
            return {"health": {"ok": True}, "identity": {"name": "Muse"}}

        def renew_one_tap(self, cookies_map, cookies_exp=None, timeout=None):
            self.onetap_calls += 1
            if self.fail_proactive_transient:
                raise TransientGatewayError("temporary proxy 502")
            now_ts = int(time.time())
            new_parsed = parse_cookies(
                json.dumps(
                    {
                        "cookies": {
                            "hatch_sess": f"sess_minted_{self.onetap_calls}",
                            ONE_TAP_COOKIE: f"ot_minted_{self.onetap_calls}",
                            DEVICE_COOKIE: f"dev_minted_{self.onetap_calls}",
                        },
                        "expires": {
                            "hatch_sess": now_ts + 30 * 86400,
                            ONE_TAP_COOKIE: now_ts + 90 * 86400,
                            DEVICE_COOKIE: now_ts + 30 * 86400,
                        },
                    }
                )
            )
            return {"parsed": new_parsed, "display_label": "heal@example.com"}

    client = SmartClient()
    svc, db, box = _build_service(tmp_path, client)
    try:
        # 1) Reactive 401 self-healing: expired 7d cookie + valid __Host-hatch_one_tap heals into ALIVE
        initial_json = json.dumps(
            {
                "cookies": {
                    "hatch_sess": "expired_7d",
                    ONE_TAP_COOKIE: "ot_initial",
                },
                "expires": {
                    "hatch_sess": int(time.time()) + 20 * 86400,
                    ONE_TAP_COOKIE: int(time.time()) + 80 * 86400,
                },
            }
        )
        acc = await svc.create_account(
            AccountCreate(name="HealAcc", cookies=initial_json, vm_id="vm-heal-1", skip_live_check=True)
        )
        assert acc.one_tap_ready is True
        orig_fp = acc.cookie_fingerprint

        res = await svc.probe_account(acc.id, interactive=True)
        assert res.status == AccountStatus.ALIVE
        assert res.cookie_fingerprint != orig_fp
        assert res.cookie_rotated_at is not None
        assert res.one_tap_ready is True
        assert client.onetap_calls == 1
        events = svc.list_events(acc.id)
        assert any(e.event_type == "ONETAP_RENEWED" and "reactive_401" in e.detail for e in events)
        assert not any(e.event_type == "COOKIE_EXPIRED" for e in events)

        # 2) Periodic 12h /api/session refresh rotates hatch_vml + hatch_sess without discarding probe commit
        db.update_account(
            acc.id,
            {
                "cached_tokens_enc": None,
                "last_session_check_at": time.time() - 13 * 3600,
            },
        )
        before_sessions = client.session_calls
        res2 = await svc.probe_account(acc.id, interactive=True)
        assert res2.status == AccountStatus.ALIVE
        assert client.session_calls == before_sessions + 1
        stored_cookies = box.decrypt_str(db.get_account(acc.id)["cookies_enc"])
        assert "sess_rotated_by_session" in stored_cookies
        assert "vml_rotated_" in stored_cookies

        # 3) Proactive 5-day age trigger: transient failure must NOT break ALIVE probe
        db.update_account(
            acc.id,
            {
                "cached_tokens_enc": None,
                "last_onetap_at": time.time() - 6 * 86400,
            },
        )
        client.fail_proactive_transient = True
        res3 = await svc.probe_account(acc.id, interactive=True)
        assert res3.status == AccountStatus.ALIVE
        assert client.onetap_calls == 2

        # Once backoff clears and upstream recovers, proactive renewal mints fresh cookies
        svc._runtime(acc.id).onetap_backoff_until = 0.0
        client.fail_proactive_transient = False
        db.update_account(acc.id, {"cached_tokens_enc": None})
        res4 = await svc.probe_account(acc.id, interactive=True)
        assert res4.status == AccountStatus.ALIVE
        assert client.onetap_calls == 3
        stored_after_proactive = box.decrypt_str(db.get_account(acc.id)["cookies_enc"])
        assert "sess_minted_3" in stored_after_proactive
    finally:
        await svc.shutdown()
        db.close()


def test_legacy_db_migration_backfill_smart_upsert_and_extension_zip(tmp_path):
    db_path = tmp_path / "legacy.db"
    master_key = generate_master_key()
    box = SecretBox(master_key)

    # Create a legacy pre-migration accounts table (without new cookie_meta/exp columns)
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE accounts (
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
        )
        """
    )
    now = time.time()
    legacy_cookie = f"hatch_sess=legacy_s1; {ONE_TAP_COOKIE}=legacy_ot1"
    conn.execute(
        """
        INSERT INTO accounts (
            id, name, notes, enabled, cookies_enc, cookie_fingerprint,
            cookie_updated_at, vm_id, node_id, status, created_at, updated_at
        ) VALUES (?, ?, '', 1, ?, 'deadbeef', ?, 'vm-legacy-1', 'node1', 'COOKIE_EXPIRED', ?, ?)
        """,
        ("grko15", "grko15-voice", box.encrypt_str(legacy_cookie), now - 200 * 3600, now - 200 * 3600, now),
    )
    conn.commit()
    conn.close()

    class UpsertStubClient:
        supports_cookie_harvest = True

        def fetch_access_token(self, cookies, timeout=None, *, cookie_sink=None):
            return "at_ok"

        def fetch_session_info(self, cookies, timeout=None, *, cookie_sink=None):
            if "for_legacy_vm" in cookies:
                return {"vm_id": "vm-legacy-1"}
            return {"vm_id": "vm-brand-new"}

        def fetch_hatch_token(self, cookies, access_token, vm_id, timeout=None, *, cookie_sink=None):
            return "ht_ok"

        def wake_vm(self, cookies, access_token, vm_id, retry_count=0, timeout=None, *, cookie_sink=None):
            return {"ok": True}

        def probe_gateway(self, cookies, vm_id, access_token, hatch_token, fetch_identity=False):
            return {"health": {"ok": True}, "identity": {"name": "Muse"}}

    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=master_key,
        WARDEN_DB_PATH=str(db_path),
        WARDEN_AUTH_MODE="none",
    )
    app = create_app(settings=settings, client_override=UpsertStubClient(), enable_scheduler=False)

    with TestClient(app) as client:
        # Startup migration + backfill ran automatically, and raw secrets never leak
        accs = client.get("/api/accounts")
        assert accs.status_code == 200
        assert "legacy_ot1" not in accs.text
        assert "legacy_s1" not in accs.text
        acc_list = accs.json()
        assert len(acc_list) == 1
        assert acc_list[0]["id"] == "grko15"
        assert acc_list[0]["one_tap_ready"] is True
        assert acc_list[0]["cookie_count"] == 2

        # Smart Bulk Upsert: line 1 has NO name prefix, matches grko15 via vm-legacy-1; line 2 creates new account
        line1 = json.dumps(
            {
                "cookies": {
                    "hatch_sess": "for_legacy_vm_fresh",
                    ONE_TAP_COOKIE: "ot_fresh_90d",
                },
                "expires": {
                    "hatch_sess": int(now) + 30 * 86400,
                    ONE_TAP_COOKIE: int(now) + 90 * 86400,
                },
            }
        )
        line2 = "NewAcc | " + json.dumps(
            {
                "cookies": {
                    "hatch_sess": "for_new_vm_fresh",
                    ONE_TAP_COOKIE: "ot_new_90d",
                },
                "expires": {
                    "hatch_sess": int(now) + 30 * 86400,
                    ONE_TAP_COOKIE: int(now) + 90 * 86400,
                },
            }
        )
        bulk = client.post(
            "/api/accounts/bulk",
            json={"raw_lines": f"{line1}\n{line2}", "upsert_existing": True},
        )
        assert bulk.status_code == 200
        bj = bulk.json()
        assert bj["updated_count"] == 1
        assert bj["created_count"] == 1
        assert bj["failed_count"] == 0
        assert bj["results"][0]["account_id"] == "grko15"
        assert bj["results"][0]["action"] == "updated"
        assert bj["results"][0]["status"] == "NEW"
        assert bj["results"][1]["action"] == "created"
        assert bj["results"][1]["name"] == "NewAcc"

        # POST /api/accounts with upsert_existing=True & blank name updates grko15 in-place via vm_id
        add_upsert = client.post(
            "/api/accounts",
            json={
                "name": "",
                "cookies": json.dumps(
                    {
                        "cookies": {
                            "hatch_sess": "for_legacy_vm_v2",
                            ONE_TAP_COOKIE: "ot_v2",
                        }
                    }
                ),
                "upsert_existing": True,
            },
        )
        assert add_upsert.status_code == 200
        assert add_upsert.headers.get("x-account-action") == "updated"
        assert add_upsert.json()["id"] == "grko15"
        assert add_upsert.json()["name"] == "grko15-voice"

        # POST /api/accounts with blank name + Label | JSON creates new account using label as name
        add_labeled = client.post(
            "/api/accounts",
            json={
                "cookies": f"LabeledAcc | {json.dumps({'cookies': {'hatch_sess': 'brand_new_lbl', ONE_TAP_COOKIE: 'ot_lbl'}})}",
                "upsert_existing": False,
                "skip_live_check": True,
            },
        )
        assert add_labeled.status_code == 201
        assert add_labeled.headers.get("x-account-action") == "created"
        assert add_labeled.json()["name"] == "LabeledAcc"
        assert add_labeled.json()["one_tap_ready"] is True

        # PUT /api/accounts/{id}/cookie accepts Label | JSON directly
        put_labeled = client.put(
            f"/api/accounts/{add_labeled.json()['id']}/cookie",
            json={
                "cookies": f"LabeledAcc | {json.dumps({'cookies': {'hatch_sess': 'brand_new_lbl_2', ONE_TAP_COOKIE: 'ot_lbl_2'}})}",
                "skip_live_check": True,
            },
        )
        assert put_labeled.status_code == 200
        assert put_labeled.json()["one_tap_ready"] is True

        # Extension zip endpoint returns valid offline MV3 bundle
        zresp = client.get("/api/extension.zip")
        assert zresp.status_code == 200
        assert zresp.headers["content-type"] == "application/zip"
        assert "no-store" in zresp.headers.get("cache-control", "")

        with zipfile.ZipFile(io.BytesIO(zresp.content)) as zf:
            names = set(zf.namelist())
            expected = {
                "muse-warden-extension/manifest.json",
                "muse-warden-extension/popup.html",
                "muse-warden-extension/popup.css",
                "muse-warden-extension/popup.js",
                "muse-warden-extension/README.md",
            }
            assert expected <= names
            manifest = json.loads(zf.read("muse-warden-extension/manifest.json").decode("utf-8"))
            assert manifest["manifest_version"] == 3
            assert manifest["incognito"] == "spanning"
            assert manifest["host_permissions"] == ["https://muse.ai/*", "https://*.muse.ai/*"]
            html = zf.read("muse-warden-extension/popup.html").decode("utf-8")
            assert not re.search(r"<script[^>]*>[^<]+</script>", html, re.I)
            assert not re.search(r"\son[a-z]+\s*=", html, re.I)
