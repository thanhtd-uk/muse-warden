import logging
import time

import httpx

from muse_warden.alerts import AlertNotifier
from muse_warden.config import Settings
from muse_warden.crypto import SecretBox, generate_master_key
from muse_warden.db import Database
from muse_warden.models import AccountCreate, AccountStatus
from muse_warden.muse_client import CookieExpiredError
from muse_warden.service import MuseAccountService
from muse_warden.sse import EventBroker


async def test_alerts_debounce_cookie_instant_degraded_grouping_and_no_secret_leak():
    sent = []

    class CapturingNotifier(AlertNotifier):
        async def send(self, title, text, metadata=None):
            sent.append((title, text, metadata or {}))
            return True

    notifier = CapturingNotifier(webhook_url="https://open.larksuite.com/open-apis/bot/v2/hook/secret")
    assert notifier._redacted_url == "https://open.larksuite.com/***"

    # 1. Transient failure #1 -> debounced (NO alert yet)
    st = await notifier.notify_account_transition(
        "acc-01", "Muse 1", "ALIVE", "ALIVE", "TRANSIENT_ERROR", 1, False, {}
    )
    assert sent == []

    # 2. Transient failure #2 -> fires alert
    st = await notifier.notify_account_transition(
        "acc-01", "Muse 1", "ALIVE", "ERROR", "TRANSIENT_ERROR", 2, False, st
    )
    assert len(sent) == 1
    assert "acc-01" in sent[0][0]
    assert "secret" not in sent[0][1]

    # 3. Recovery -> fires recovery alert and clears active_alert
    st = await notifier.notify_account_transition(
        "acc-01", "Muse 1", "ERROR", "ALIVE", None, 0, False, st
    )
    assert len(sent) == 2
    assert "RECOVERED" in sent[1][0]

    # 4. COOKIE_EXPIRED -> fires immediately even on failure #1
    st = await notifier.notify_account_transition(
        "acc-02", "Muse 2", "ALIVE", "COOKIE_EXPIRED", "COOKIE_EXPIRED", 1, False, {}
    )
    assert len(sent) == 3
    assert "COOKIE_EXPIRED" in sent[2][0]

    # 5. When circuit breaker is DEGRADED, individual transient alerts are muted
    await notifier.notify_account_transition(
        "acc-03", "Muse 3", "ALIVE", "ERROR", "TRANSIENT_ERROR", 2, True, {}
    )
    assert len(sent) == 3

    # 6. Grouped Circuit Breaker alert
    await notifier.notify_circuit_breaker("NORMAL", "DEGRADED", 26, 50)
    assert len(sent) == 4
    assert "26/50" in sent[3][1]


async def test_httpx_logger_silenced_and_exception_log_never_leaks_webhook_token(monkeypatch, caplog):
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING

    class BoomClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def post(self, url, **_kw):
            raise httpx.ConnectTimeout(f"timed out posting to {url}")

    monkeypatch.setattr(httpx, "AsyncClient", BoomClient)
    secret_hook = "https://api.telegram.org/bot999999:SECRET_TOKEN_XYZ/sendMessage"
    notifier = AlertNotifier(webhook_url=secret_hook, telegram_chat_id="123")

    with caplog.at_level(logging.WARNING, logger="muse_warden.alerts"):
        ok = await notifier.send("Title", "Body")
    assert ok is False
    assert "SECRET_TOKEN_XYZ" not in caplog.text
    assert "https://api.telegram.org/***" in caplog.text
    assert "ConnectTimeout" in caplog.text


async def test_failed_cookie_expired_alert_retries_via_scheduler_without_muse_calls(tmp_path):
    class FlakyWebhookNotifier(AlertNotifier):
        def __init__(self):
            super().__init__(webhook_url="https://open.larksuite.com/open-apis/bot/v2/hook/tok")
            self.fail_next = True
            self.delivered = []

        async def send(self, title, text, metadata=None):
            if self.fail_next:
                return False
            self.delivered.append((title, text))
            return True

    class CountingStubClient:
        def __init__(self):
            self.calls = 0

        def fetch_access_token(self, cookies):
            self.calls += 1
            raise CookieExpiredError("401 expired")

    key = generate_master_key()
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=key,
        WARDEN_DB_PATH=str(tmp_path / "alert_retry.db"),
        WARDEN_AUTH_MODE="none",
    )
    db = Database(settings.warden_db_path)
    box = SecretBox(key)
    client = CountingStubClient()
    notifier = FlakyWebhookNotifier()
    svc = MuseAccountService(settings, db, box, client, notifier, EventBroker())
    try:
        acc = await svc.create_account(
            AccountCreate(name="AlertAcc", cookies="hatch_sess=s1", vm_id="vm-1", skip_live_check=True)
        )
        res = await svc.probe_account(acc.id)
        assert res.status == AccountStatus.COOKIE_EXPIRED
        assert notifier.delivered == []

        row = db.get_account(acc.id)
        assert row is not None
        assert "pending_alert" in row["alert_state_json"]
        assert "active_alert" not in row["alert_state_json"]

        # Webhook recovers; process_pending_alerts retries without touching muse.ai
        calls_before = client.calls
        notifier.fail_next = False
        retried = await svc.process_pending_alerts(now=time.time() + 120)
        assert retried == 1
        assert client.calls == calls_before
        assert len(notifier.delivered) == 1
        assert "COOKIE_EXPIRED" in notifier.delivered[0][0]

        row_after = db.get_account(acc.id)
        assert row_after is not None
        assert "active_alert" in row_after["alert_state_json"]
        assert "pending_alert" not in row_after["alert_state_json"]
    finally:
        await svc.shutdown()
        db.close()
