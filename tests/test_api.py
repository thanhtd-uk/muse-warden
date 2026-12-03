import time

from fastapi.testclient import TestClient

from muse_warden.api import create_app
from muse_warden.config import Settings
from muse_warden.crypto import generate_master_key
from muse_warden.muse_client import CookieExpiredError


class ApiStubClient:
    def fetch_access_token(self, cookies):
        if "expired" in cookies:
            raise CookieExpiredError("401 invalid")
        return "at_ok"

    def fetch_session_info(self, cookies):
        return {"vm_id": "vm-api"}

    def fetch_hatch_token(self, cookies, access_token, vm_id):
        return "ht_ok"

    def wake_vm(self, cookies, access_token, vm_id, retry_count=0):
        return {"ok": True}

    def probe_gateway(self, cookies, vm_id, access_token, hatch_token, fetch_identity=False):
        return {"health": {"ok": True}, "identity": {"name": "Muse"}}


def test_end_to_end_api_crud_wake_all_and_cancel(tmp_path):
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=generate_master_key(),
        WARDEN_DB_PATH=str(tmp_path / "api.db"),
        WARDEN_AUTH_MODE="none",
        WARDEN_WAKE_ALL_TARGET_DURATION_SEC=0,
    )
    app = create_app(
        settings=settings,
        client_override=ApiStubClient(),
        enable_scheduler=False,
    )

    with TestClient(app) as client:
        # /healthz returns plain "ok"
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.text == "ok"

        # UI loads cleanly without external CDN references or buggy dotted :disabled
        ui = client.get("/")
        assert ui.status_code == 200
        assert "/static/vendor/alpine.min.js" in ui.text
        assert "cdn.jsdelivr.net" not in ui.text
        assert ':disabled="isBusy(acc.id)"' in ui.text
        assert ':disabled="busyIds[acc.id]"' not in ui.text

        # Live cookie check rejects invalid cookie immediately
        bad = client.post(
            "/api/accounts",
            json={"name": "Bad", "cookies": "hatch_sess=expired_val"},
        )
        assert bad.status_code == 400

        # Create valid account & ensure raw cookie NEVER leaks in API response
        good = client.post(
            "/api/accounts",
            json={"name": "Muse One", "cookies": "hatch_sess=super_secret_cookie"},
        )
        assert good.status_code == 201
        acc_json = good.json()
        assert acc_json["id"] == "acc-01"
        assert acc_json["vm_id"] == "vm-api"
        assert "super_secret_cookie" not in good.text

        # Bulk import
        bulk = client.post(
            "/api/accounts/bulk",
            json={"raw_lines": "Muse Two | hatch_sess=s2\nhatch_sess=s3"},
        )
        assert bulk.status_code == 200
        assert bulk.json()["created_count"] == 2

        # Probe one
        pr = client.post("/api/accounts/acc-01/probe")
        assert pr.status_code == 200
        assert pr.json()["status"] == "ALIVE"

        # Wake All + wait briefly for completion
        wa = client.post("/api/jobs/wake-all")
        assert wa.status_code == 200
        for _ in range(30):
            st = client.get("/api/system").json()["wake_all"]
            if not st["running"]:
                break
            time.sleep(0.05)
        assert st["completed"] == 3
        assert st["succeeded"] == 3

        # Cancel endpoint works cleanly
        assert client.post("/api/jobs/wake-all/cancel").status_code == 200
        assert len(client.get("/api/accounts/acc-01/events").json()) >= 2
