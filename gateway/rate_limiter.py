"""In-memory sliding-window rate limiter + brute-force lockout (Person B).

Both classes keep a deque of timestamps per identifier, e.g. "ip:127.0.0.1"
or "key:<key_id>", and only count events inside the last `window_seconds`.

Memory bound: an attacker who sends requests from many identifiers would
otherwise grow the dict forever (a memory-exhaustion DoS). Identifiers whose
events have all aged out are swept once per window.
"""
import time
from collections import defaultdict, deque


class _SlidingWindow:
    def __init__(self, window_seconds: float, clock=time.monotonic):
        self.window = window_seconds
        self._clock = clock
        self._events = defaultdict(deque)
        self._last_sweep = clock()

    def _trim(self, identifier):
        now = self._clock()
        if now - self._last_sweep >= self.window:
            self._sweep(now)
        q = self._events[identifier]
        while q and now - q[0] >= self.window:
            q.popleft()
        return q, now

    def _sweep(self, now):
        stale = [k for k, q in self._events.items() if not q or now - q[-1] >= self.window]
        for k in stale:
            del self._events[k]
        self._last_sweep = now

    def tracked(self) -> int:
        """Number of identifiers currently held in memory (used by tests)."""
        return len(self._events)

    def reset(self) -> None:
        self._events.clear()


class RateLimiter(_SlidingWindow):
    """Allow at most `max_requests` per `window_seconds` for each identifier."""

    def __init__(self, max_requests: int, window_seconds: float, clock=time.monotonic):
        super().__init__(window_seconds, clock)
        self.max = max_requests

    @property
    def _hits(self):  # kept for older tests that clear it directly
        return self._events

    def check(self, identifier: str):
        """Returns (allowed, retry_after_seconds). Records the hit if allowed."""
        q, now = self._trim(identifier)
        if len(q) >= self.max:
            return False, self.window - (now - q[0])
        q.append(now)
        return True, 0.0


class FailureLockout(_SlidingWindow):
    """Locks an identifier out after N failures inside the window
    (protects against brute-force key / password guessing)."""

    def __init__(self, max_failures=5, window_seconds=60, clock=time.monotonic):
        super().__init__(window_seconds, clock)
        self.max = max_failures

    @property
    def _fails(self):  # kept for older tests that clear it directly
        return self._events

    def record_failure(self, identifier: str) -> None:
        q, now = self._trim(identifier)
        q.append(now)

    def is_locked(self, identifier: str) -> bool:
        q, _ = self._trim(identifier)
        locked = len(q) >= self.max
        if not q:
            self._events.pop(identifier, None)  # don't keep empty entries
        return locked
