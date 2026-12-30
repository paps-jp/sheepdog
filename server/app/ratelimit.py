"""Tiny in-memory fixed-window rate limiter (no extra deps).

Good enough to blunt credential-stuffing / enrollment abuse on a single process.
For multi-worker prod, front with a shared limiter (nginx limit_req / Redis).
"""
import threading
import time

_lock = threading.Lock()
_buckets: dict[str, tuple[int, float]] = {}


def allow(key: str, limit: int, window_s: float) -> bool:
    now = time.monotonic()
    with _lock:
        count, start = _buckets.get(key, (0, now))
        if now - start >= window_s:
            count, start = 0, now
        count += 1
        _buckets[key] = (count, start)
        return count <= limit
