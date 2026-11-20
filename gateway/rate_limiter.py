"""In-memory sliding-window rate limiter + brute-force lockout."""
import time
from collections import defaultdict, deque


class RateLimiter:
    """Allow at most `max_requests` per `window_seconds` for each identifier
    (e.g. "ip:127.0.0.1" or "key:<key_id>")."""

    def __init__(self, max_requests: int, window_seconds: float, clock=time.monotonic):
        self.max = max_requests
        self.window = window_seconds
        self._clock = clock
        self._hits = defaultdict(deque)

    def check(self, identifier: str):
        """Returns (allowed, retry_after_seconds). Records the hit if allowed."""
        now = self._clock()
        q = self._hits[identifier]
        while q and now - q[0] >= self.window:
            q.popleft()
        if len(q) >= self.max:
            return False, self.window - (now - q[0])
        q.append(now)
        return True, 0.0


class FailureLockout:
    """Locks an identifier out after N failures inside the window
    (protects against brute-force key / password guessing)."""

    def __init__(self, max_failures=5, window_seconds=60, clock=time.monotonic):
        self.max = max_failures
        self.window = window_seconds
        self._clock = clock
        self._fails = defaultdict(deque)

    def _trim(self, identifier):
        q, now = self._fails[identifier], self._clock()
        while q and now - q[0] >= self.window:
            q.popleft()
        return q

    def record_failure(self, identifier: str) -> None:
        self._trim(identifier).append(self._clock())

    def is_locked(self, identifier: str) -> bool:
        return len(self._trim(identifier)) >= self.max
