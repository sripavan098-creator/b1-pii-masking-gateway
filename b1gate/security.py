"""API rate-limiting and HTTP security utilities for b1gate."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(self, max_requests: int = 240, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self.blocked_count = 0

    def allow(self, key: str) -> tuple[bool, int]:
        """Return (allowed, remaining_requests)."""
        now = time.monotonic()
        with self._lock:
            dq = self._hits[key]
            while dq and (now - dq[0]) > self.window_seconds:
                dq.popleft()
            if len(dq) >= self.max_requests:
                self.blocked_count += 1
                return False, 0
            dq.append(now)
            return True, max(0, self.max_requests - len(dq))
