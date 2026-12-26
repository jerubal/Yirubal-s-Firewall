"""Global concurrency and per-resolved-IP traffic governance (C2 / FR-18)."""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager


class TrafficGovernor:
    """Enforces global concurrency cap and per-IP inter-request pacing."""

    def __init__(
        self,
        *,
        max_concurrency: int = 8,
        per_host_delay_ms: int = 100,
        jitter_ms: int = 0,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        rng: Callable[[], float] = random.random,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        if per_host_delay_ms < 0 or jitter_ms < 0:
            raise ValueError("delays must be >= 0")

        self.max_concurrency = max_concurrency
        self.per_host_delay_s = per_host_delay_ms / 1000.0
        self.jitter_s = jitter_ms / 1000.0
        self._clock = clock
        self._sleeper = sleeper
        self._rng = rng
        self._semaphore = threading.BoundedSemaphore(max_concurrency)
        self._state_lock = threading.Lock()
        self._next_allowed_by_ip: dict[str, float] = {}
        self._active = 0
        self.peak_concurrency = 0
        self.total_permits = 0

    @contextmanager
    def acquire(self, resolved_ip: str) -> Iterator[None]:
        """Acquire global concurrency slot and pace requests keyed by resolved IP."""
        self._semaphore.acquire()
        try:
            wait_s = 0.0
            with self._state_lock:
                now = self._clock()
                next_ok = self._next_allowed_by_ip.get(resolved_ip, now)
                target_start = max(now, next_ok)
                wait_s = max(0.0, target_start - now)
                jitter = (self._rng() * self.jitter_s) if self.jitter_s > 0 else 0.0
                self._next_allowed_by_ip[resolved_ip] = target_start + self.per_host_delay_s + jitter
                self._active += 1
                self.total_permits += 1
                if self._active > self.peak_concurrency:
                    self.peak_concurrency = self._active

            if wait_s > 0:
                self._sleeper(wait_s)
            try:
                yield
            finally:
                with self._state_lock:
                    self._active -= 1
        finally:
            self._semaphore.release()
