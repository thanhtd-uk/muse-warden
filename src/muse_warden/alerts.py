"""Optional push alerting (Lark / Telegram / Generic) with 2-step debounce & CB grouping."""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from .crypto import redact_url

logger = logging.getLogger("muse_warden.alerts")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


class AlertNotifier:
    """Delivers state-transition alerts without leaking secrets or webhook URLs."""

    def __init__(
        self,
        webhook_url: str = "",
        provider: str = "auto",
        telegram_chat_id: str = "",
        public_url: str = "https://muse-warden.example.com",
    ) -> None:
        self.webhook_url = webhook_url.strip()
        self.provider = provider
        self.telegram_chat_id = telegram_chat_id.strip()
        self.public_url = public_url.rstrip("/")
        self._redacted_url = redact_url(self.webhook_url)

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def _detect_provider(self) -> str:
        if self.provider != "auto":
            return self.provider
        low = self.webhook_url.lower()
        if "open.feishu.cn" in low or "open.larksuite.com" in low:
            return "lark"
        if "api.telegram.org" in low:
            return "telegram"
        return "generic"

    def _build_payload(self, title: str, text: str, metadata: dict[str, Any]) -> dict[str, Any]:
        kind = self._detect_provider()
        full_text = f"{title}\n{text}"
        if kind == "lark":
            return {"msg_type": "text", "content": {"text": full_text}}
        if kind == "telegram":
            payload: dict[str, Any] = {"text": full_text, "disable_web_page_preview": True}
            if self.telegram_chat_id:
                payload["chat_id"] = self.telegram_chat_id
            return payload
        return {
            "title": title,
            "message": text,
            "admin_url": self.public_url,
            "meta": metadata,
        }

    async def send(self, title: str, text: str, metadata: dict[str, Any] | None = None) -> bool:
        if not self.enabled:
            return False
        payload = self._build_payload(title, text, metadata or {})
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(self.webhook_url, json=payload)
            if resp.status_code >= 400:
                logger.warning(
                    "Alert webhook %s returned HTTP %s",
                    self._redacted_url,
                    resp.status_code,
                )
                return False
            return True
        except Exception as exc:
            logger.warning(
                "Failed sending alert to %s (%s)",
                self._redacted_url,
                type(exc).__name__,
            )
            return False

    async def notify_account_transition(
        self,
        account_id: str,
        account_name: str,
        old_status: str,
        new_status: str,
        error_code: str | None,
        consecutive_failures: int,
        circuit_degraded: bool,
        alert_state: dict[str, Any],
    ) -> dict[str, Any]:
        """Evaluate debounce + CB rules and send per-account alert if warranted.

        Returns updated alert_state dict to persist on the account.
        """
        state = dict(alert_state or {})
        active_alert = state.get("active_alert")

        # Recovery transition
        if new_status == "ALIVE":
            state.pop("pending_alert", None)
            if active_alert and not circuit_degraded:
                ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
                ok = await self.send(
                    title=f"[muse-warden] RECOVERED: {account_name} ({account_id})",
                    text=(
                        f"Status: {old_status} -> ALIVE\n"
                        f"Time: {ts}\n"
                        f"Admin: {self.public_url}"
                    ),
                    metadata={
                        "account_id": account_id,
                        "old_status": old_status,
                        "new_status": new_status,
                    },
                )
                if ok or not self.enabled:
                    state.pop("active_alert", None)
            elif active_alert:
                state.pop("active_alert", None)
            return state

        # Suppress individual alerts while Circuit Breaker is DEGRADED
        if circuit_degraded and new_status != "COOKIE_EXPIRED":
            return state

        should_alert = False
        if new_status == "COOKIE_EXPIRED":
            should_alert = active_alert != "COOKIE_EXPIRED"
        elif new_status == "ERROR" and consecutive_failures >= 2:
            should_alert = active_alert != "ERROR"
        elif consecutive_failures >= 2 and error_code in ("TRANSIENT_ERROR", "RATE_LIMITED"):
            should_alert = active_alert != error_code

        if should_alert:
            now = time.time()
            ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now))
            tag = new_status if new_status in ("COOKIE_EXPIRED", "ERROR") else (error_code or new_status)
            ok = await self.send(
                title=f"[muse-warden] ALERT {tag}: {account_name} ({account_id})",
                text=(
                    f"Status: {old_status} -> {new_status}\n"
                    f"Error: {error_code or 'unknown'} (failures={consecutive_failures})\n"
                    f"Time: {ts}\n"
                    f"Admin: {self.public_url}"
                ),
                metadata={
                    "account_id": account_id,
                    "old_status": old_status,
                    "new_status": new_status,
                    "error_code": error_code,
                    "consecutive_failures": consecutive_failures,
                },
            )
            if ok:
                state["active_alert"] = tag
                state["last_alert_at"] = now
                state.pop("pending_alert", None)
            elif self.enabled:
                # Webhook failed: queue pending_alert for scheduler retry without setting active_alert
                prev_attempts = int((state.get("pending_alert") or {}).get("attempts", 0))
                attempts = prev_attempts + 1
                shift = min(max(0, attempts - 1), 6)
                delay = min(3600.0, 60.0 * (1 << shift))
                state["pending_alert"] = {
                    "tag": tag,
                    "old_status": old_status,
                    "new_status": new_status,
                    "error_code": error_code,
                    "consecutive_failures": consecutive_failures,
                    "attempts": attempts,
                    "next_retry_at": now + delay,
                }

        return state

    async def retry_pending_alert(
        self,
        account_id: str,
        account_name: str,
        alert_state: dict[str, Any],
        circuit_degraded: bool,
        now: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Retry one pending_alert if due. Returns (updated_state, state_changed)."""
        now = time.time() if now is None else now
        state = dict(alert_state or {})
        pending = state.get("pending_alert")
        if not isinstance(pending, dict) or not self.enabled:
            return state, False
        tag = str(pending.get("tag") or "ALERT")
        if circuit_degraded and tag != "COOKIE_EXPIRED":
            return state, False
        if now < float(pending.get("next_retry_at") or 0):
            return state, False

        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now))
        old_status = str(pending.get("old_status") or "UNKNOWN")
        new_status = str(pending.get("new_status") or tag)
        error_code = pending.get("error_code")
        failures = int(pending.get("consecutive_failures") or 1)
        ok = await self.send(
            title=f"[muse-warden] ALERT {tag}: {account_name} ({account_id})",
            text=(
                f"Status: {old_status} -> {new_status}\n"
                f"Error: {error_code or 'unknown'} (failures={failures})\n"
                f"Time: {ts}\n"
                f"Admin: {self.public_url}"
            ),
            metadata={
                "account_id": account_id,
                "old_status": old_status,
                "new_status": new_status,
                "error_code": error_code,
                "consecutive_failures": failures,
                "retry_attempt": int(pending.get("attempts") or 1),
            },
        )
        if ok:
            state["active_alert"] = tag
            state["last_alert_at"] = now
            state.pop("pending_alert", None)
        else:
            attempts = int(pending.get("attempts") or 1) + 1
            shift = min(max(0, attempts - 1), 6)
            delay = min(3600.0, 60.0 * (1 << shift))
            updated_pending = dict(pending)
            updated_pending["attempts"] = attempts
            updated_pending["next_retry_at"] = now + delay
            state["pending_alert"] = updated_pending
        return state, True

    async def notify_circuit_breaker(
        self,
        old_state: str,
        new_state: str,
        failed_count: int,
        total_count: int,
    ) -> None:
        if old_state == new_state:
            return
        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        if new_state == "DEGRADED":
            await self.send(
                title="[muse-warden] CIRCUIT BREAKER DEGRADED",
                text=(
                    f"{failed_count}/{total_count} accounts failing gateway/network probes.\n"
                    f"Auto-wake paused temporarily; individual alerts muted.\n"
                    f"Time: {ts}\n"
                    f"Admin: {self.public_url}"
                ),
                metadata={
                    "circuit_state": new_state,
                    "failed": failed_count,
                    "total": total_count,
                },
            )
        elif old_state in ("DEGRADED", "HALF_OPEN") and new_state == "NORMAL":
            await self.send(
                title="[muse-warden] CIRCUIT BREAKER NORMAL",
                text=(
                    f"Gateway probes recovered; auto-wake resumed.\n"
                    f"Time: {ts}\n"
                    f"Admin: {self.public_url}"
                ),
                metadata={"circuit_state": new_state},
            )
