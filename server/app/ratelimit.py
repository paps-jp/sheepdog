"""Tiny in-memory fixed-window rate limiter (no extra deps).

Good enough to blunt credential-stuffing / enrollment abuse on a single process: with several
workers each counts for itself. nginx (deploy/nginx/http.inc) counts in front for all of them.
"""
import threading
import time

_SWEEP_S = 60.0             # how often the keys whose window is over are dropped

_lock = threading.Lock()
_buckets: dict[str, tuple[int, float]] = {}     # key -> (tries so far, when the window ends)
_next_sweep = 0.0


def allow(key: str, limit: int, window_s: float) -> bool:
    global _next_sweep
    now = time.monotonic()
    with _lock:
        if now >= _next_sweep:
            for k in [k for k, (_, end) in _buckets.items() if now >= end]:
                del _buckets[k]
            _next_sweep = now + _SWEEP_S
        count, end = _buckets.get(key, (0, now + window_s))
        if now >= end:
            count, end = 0, now + window_s
        count += 1
        _buckets[key] = (count, end)
        return count <= limit


def clear(key: str) -> None:
    """Start counting `key` anew (the right password was given)."""
    with _lock:
        _buckets.pop(key, None)
