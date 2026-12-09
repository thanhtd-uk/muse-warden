"""Staggered async scheduler dispatching bounded background keep-alive probes."""

from __future__ import annotations

import asyncio
import logging
import time

from .models import CircuitState
from .service import MuseAccountService

logger = logging.getLogger("muse_warden.scheduler")


class ProbeScheduler:
    """Periodic non-blocking scheduler respecting CircuitBreaker and per-account due times."""

    def __init__(self, service: MuseAccountService, tick_sec: float = 1.0) -> None:
        self.service = service
        self.tick_sec = tick_sec
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._alert_task: asyncio.Task[None] | None = None
        self._cleanup_task: asyncio.Task[None] | None = None
        self._last_cleanup_sweep: float = 0.0
        self._in_flight: dict[str, asyncio.Task[None]] = {}

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop(), name="muse-warden-scheduler")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except BaseException:
                pass
        for t in list(self._in_flight.values()):
            t.cancel()
        if self._alert_task and not self._alert_task.done():
            self._alert_task.cancel()
            try:
                await self._alert_task
            except BaseException:
                pass
        if self._cleanup_task and not self._cleanup_task.done():
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except BaseException:
                pass
        if self._in_flight:
            await asyncio.gather(*self._in_flight.values(), return_exceptions=True)
        self._in_flight.clear()

    async def _run_pending_alerts(self) -> None:
        try:
            await self.service.process_pending_alerts()
        except Exception:
            logger.exception("Unhandled error retrying pending alerts")

    async def _run_test_chat_cleanup(self) -> None:
        try:
            await self.service.sweep_test_chat_sessions()
        except Exception:
            logger.exception("Unhandled error sweeping test chat sessions")
        try:
            await self.service.sweep_test_voice_calls()
        except Exception:
            logger.exception("Unhandled error sweeping test voice calls")

    async def _run_one(self, account_id: str, permit_id: int | None = None) -> None:
        try:
            await self.service.probe_account(
                account_id, interactive=False, cb_permit=permit_id
            )
        except Exception:
            logger.exception("Unhandled error probing account %s", account_id)
        finally:
            self.service.circuit.release_permit(permit_id)
            self._in_flight.pop(account_id, None)

    async def run_once(self) -> int:
        """Dispatch due account probes for one tick. Returns number of tasks started."""
        if self.service.alerts.enabled and (
            self._alert_task is None or self._alert_task.done()
        ):
            self._alert_task = asyncio.create_task(
                self._run_pending_alerts(), name="muse-warden-alert-retry"
            )
        now = time.time()
        if now - self._last_cleanup_sweep >= 5.0 and (
            self._cleanup_task is None or self._cleanup_task.done()
        ):
            self._last_cleanup_sweep = now
            self._cleanup_task = asyncio.create_task(
                self._run_test_chat_cleanup(), name="muse-warden-test-chat-cleanup"
            )
        due = self.service.db.list_due_accounts(now)
        if not due:
            return 0

        dispatched = 0
        for row in due:
            acc_id = row["id"]
            if acc_id in self._in_flight:
                continue
            allowed, permit = self.service.circuit.acquire_probe_permit(now)
            if not allowed:
                break
            task = asyncio.create_task(
                self._run_one(acc_id, permit), name=f"probe-{acc_id}"
            )
            self._in_flight[acc_id] = task
            dispatched += 1
            # In HALF_OPEN state acquire_probe_permit() only lets 1 probe run at a time
            if self.service.circuit.state == CircuitState.HALF_OPEN:
                break
            # Keep pending tasks bounded so the event loop stays responsive
            if len(self._in_flight) >= self.service.settings.warden_bg_concurrency * 2:
                break
        return dispatched

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self.run_once()
            except Exception:
                logger.exception("Scheduler tick failed")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.tick_sec)
            except asyncio.TimeoutError:
                pass
