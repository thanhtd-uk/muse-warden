"""Runtime concurrency primitives: Per-account lock, AdaptiveLimiter, CircuitBreaker, Jitter."""

from __future__ import annotations

import asyncio
import random
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from .models import CircuitState


@dataclass
class AccountRuntime:
    """Per-account runtime coordination & Phase 2 Warm Window slot."""

    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    onetap_backoff_until: float = 0.0
    # Phase 2 Warm Window placeholders (unused in v1)
    _active_gw: Any = None
    _warm_until: float = 0.0


class AdaptiveLimiter:
    """Bounded concurrency limiter for background probes that throttles on 429."""

    def __init__(self, default_limit: int = 3, interactive_limit: int = 3) -> None:
        self.default_limit = max(1, default_limit)
        self._current_limit = self.default_limit
        self._active_bg = 0
        self._consecutive_ok = 0
        self._rate_limited_until = 0.0
        self._cond = asyncio.Condition()
        self.interactive_sem = asyncio.Semaphore(max(1, interactive_limit))

    @property
    def current_limit(self) -> int:
        return self._current_limit

    @property
    def active_bg(self) -> int:
        return self._active_bg

    @asynccontextmanager
    async def background_slot(self) -> AsyncIterator[None]:
        while True:
            async with self._cond:
                now = time.monotonic()
                if now < self._rate_limited_until:
                    delay = self._rate_limited_until - now
                elif self._active_bg < self._current_limit:
                    self._active_bg += 1
                    break
                else:
                    delay = None
                    await self._cond.wait()
            if delay is not None:
                await asyncio.sleep(min(delay, 5.0))
        try:
            yield
        finally:
            async with self._cond:
                self._active_bg = max(0, self._active_bg - 1)
                self._cond.notify_all()

    @asynccontextmanager
    async def interactive_slot(self) -> AsyncIterator[None]:
        async with self.interactive_sem:
            yield

    async def on_rate_limit(self, retry_after_sec: float | None = None) -> int:
        """Drop background concurrency down to 1 immediately on HTTP 429."""
        async with self._cond:
            prev = self._current_limit
            self._current_limit = 1
            self._consecutive_ok = 0
            if retry_after_sec and retry_after_sec > 0:
                self._rate_limited_until = max(
                    self._rate_limited_until,
                    time.monotonic() + min(retry_after_sec, 600.0),
                )
            self._cond.notify_all()
            return prev

    async def on_success(self) -> bool:
        """Restore background concurrency after 3 consecutive clean completions."""
        async with self._cond:
            if self._current_limit >= self.default_limit:
                return False
            self._consecutive_ok += 1
            if self._consecutive_ok >= 3:
                self._current_limit = self.default_limit
                self._consecutive_ok = 0
                self._cond.notify_all()
                return True
            return False


class CircuitBreaker:
    """Global circuit breaker protecting VPS & upstream during widespread gateway outages."""

    def __init__(
        self,
        min_accounts: int = 25,
        failure_ratio: float = 0.5,
        window_sec: int = 300,
        cooldown_sec: int = 300,
    ) -> None:
        self.min_accounts = max(1, min_accounts)
        self.failure_ratio = failure_ratio
        self.window_sec = window_sec
        self.cooldown_sec = cooldown_sec

        self.state: CircuitState = CircuitState.NORMAL
        self.cooldown_until: float | None = None
        self._half_open_permit: int | None = None
        self._permit_seq = 0
        self._samples: deque[tuple[float, str, bool]] = deque()

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_sec
        while self._samples and self._samples[0][0] < cutoff:
            self._samples.popleft()

    def acquire_probe_permit(self, now: float | None = None) -> tuple[bool, int | None]:
        """Return (allowed, permit_id). In HALF_OPEN only one probe holds a permit."""
        now = time.time() if now is None else now
        if self.state == CircuitState.NORMAL:
            return True, None
        if self.state == CircuitState.DEGRADED:
            if self.cooldown_until is not None and now >= self.cooldown_until:
                self.state = CircuitState.HALF_OPEN
                self._permit_seq += 1
                self._half_open_permit = self._permit_seq
                return True, self._half_open_permit
            return False, None
        # HALF_OPEN: allow only 1 probe at a time
        if self._half_open_permit is None:
            self._permit_seq += 1
            self._half_open_permit = self._permit_seq
            return True, self._half_open_permit
        return False, None

    def allow_probe(self, now: float | None = None) -> bool:
        allowed, _ = self.acquire_probe_permit(now)
        return allowed

    def release_permit(self, permit_id: int | None) -> None:
        """Release a HALF_OPEN permit cleanly without recording a transient failure."""
        if permit_id is not None and self._half_open_permit == permit_id:
            self._half_open_permit = None

    def record_outcome(
        self,
        account_id: str,
        is_transient_failure: bool,
        now: float | None = None,
        permit_id: int | None = None,
    ) -> tuple[CircuitState, CircuitState, int, int]:
        """Record one probe outcome. Returns (old_state, new_state, failed_count, total_count)."""
        now = time.time() if now is None else now
        old_state = self.state
        self._samples.append((now, account_id, is_transient_failure))
        self._prune(now)

        # Keep latest outcome per distinct account inside the sliding window
        latest_by_acc: dict[str, bool] = {}
        for _, acc_id, failed in self._samples:
            latest_by_acc[acc_id] = failed

        total = len(latest_by_acc)
        failed = sum(1 for v in latest_by_acc.values() if v)

        if self.state == CircuitState.HALF_OPEN:
            # Only the designated permit holder may resolve HALF_OPEN
            if permit_id is None or permit_id != self._half_open_permit:
                return old_state, self.state, failed, total
            self._half_open_permit = None
            if is_transient_failure:
                self.state = CircuitState.DEGRADED
                self.cooldown_until = now + self.cooldown_sec
            else:
                self.state = CircuitState.NORMAL
                self.cooldown_until = None
                self._samples.clear()
            return old_state, self.state, failed, total

        if self.state == CircuitState.NORMAL:
            if total >= self.min_accounts and (failed / total) >= self.failure_ratio:
                self.state = CircuitState.DEGRADED
                self.cooldown_until = now + self.cooldown_sec

        return old_state, self.state, failed, total


def apply_jitter(seconds: float, ratio: float = 0.15) -> float:
    if seconds <= 0 or ratio <= 0:
        return max(0.0, seconds)
    delta = seconds * ratio
    return max(1.0, seconds + random.uniform(-delta, delta))


def full_jitter_backoff(
    attempt: int,
    base: float = 60.0,
    cap: float = 1800.0,
    retry_after: float | None = None,
) -> float:
    """Full jitter exponential backoff, honoring Retry-After when larger."""
    shift = min(max(0, attempt - 1), 10)
    exp = min(cap, base * (1 << shift))
    jittered = random.uniform(max(5.0, exp * 0.25), exp)
    if retry_after is not None and retry_after > jittered:
        return min(cap * 2, float(retry_after))
    return jittered
