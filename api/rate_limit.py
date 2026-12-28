"""Optional Redis-backed distributed rate limiting with atomic Lua fixed window."""
from __future__ import annotations

import os
import threading

_LUA_FIXED_WINDOW = """
local current = redis.call('INCR', KEYS[1])
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
    -- New key, or a pre-existing key with no expiry (which would otherwise
    -- lock the client out forever): (re)arm the fixed window.
    redis.call('EXPIRE', KEYS[1], ARGV[1])
    ttl = tonumber(ARGV[1])
end
return {current, ttl}
"""

_CLIENT_LOCK = threading.Lock()
_CACHED_URL = ""
_CACHED_CLIENT = None
MAX_KEY_CHARS = 256


def _get_redis_client():
    """Return a cached Redis client when MIRAGE_REDIS_URL is set and `redis` is installed."""
    global _CACHED_URL, _CACHED_CLIENT
    url = os.getenv("MIRAGE_REDIS_URL", "").strip()
    if not url:
        return None
    if len(url) > 2048:
        return None
    with _CLIENT_LOCK:
        if _CACHED_URL == url and _CACHED_CLIENT is not None:
            return _CACHED_CLIENT
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError:
            return None
        old_client = _CACHED_CLIENT
        _CACHED_CLIENT = redis.from_url(
            url,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
            health_check_interval=30,
            retry_on_timeout=False,
        )
        _CACHED_URL = url
        if old_client is not None:
            try:
                old_client.close()
            except Exception:
                pass
        return _CACHED_CLIENT


def check_redis_limit(key: str, limit: int, window_sec: int) -> tuple[bool, int] | None:
    """Check rate limit in Redis.

    Returns ``(allowed, retry_after_sec)``, or ``None`` when Redis is not configured
    or unavailable (caller must fall back to local bounded limiter — never bypass).
    Invalid limit/window/key inputs also return ``None`` so the caller applies
    its bounded local limiter rather than an unbounded Redis window.
    """
    if not isinstance(key, str) or not key or len(key) > MAX_KEY_CHARS:
        return None
    if isinstance(limit, bool) or isinstance(window_sec, bool):
        return None
    try:
        limit_i = int(limit)
        window_i = int(window_sec)
    except (TypeError, ValueError):
        return None
    if not (1 <= limit_i <= 100000) or not (1 <= window_i <= 86400):
        return None
    client = _get_redis_client()
    if client is None:
        return None
    try:
        count, ttl = client.eval(_LUA_FIXED_WINDOW, 1, f"mirage:rl:{key}", window_i)
        count_i = int(count)
        retry_after = max(1, int(ttl) if int(ttl) > 0 else window_i)
        return (count_i <= limit_i, retry_after)
    except Exception:
        # Fail back to local bounded limiter; never bypass rate limiting on Redis errors.
        return None
