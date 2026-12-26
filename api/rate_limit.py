"""Optional Redis-backed distributed rate limiting with atomic Lua fixed window."""
from __future__ import annotations

import os
import threading

_LUA_FIXED_WINDOW = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""

_CLIENT_LOCK = threading.Lock()
_CACHED_URL = ""
_CACHED_CLIENT = None


def _get_redis_client():
    """Return a cached Redis client when MIRAGE_REDIS_URL is set and `redis` is installed."""
    global _CACHED_URL, _CACHED_CLIENT
    url = os.getenv("MIRAGE_REDIS_URL", "").strip()
    if not url:
        return None
    with _CLIENT_LOCK:
        if _CACHED_URL == url and _CACHED_CLIENT is not None:
            return _CACHED_CLIENT
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError:
            return None
        _CACHED_CLIENT = redis.from_url(url, socket_connect_timeout=1.5, socket_timeout=1.5)
        _CACHED_URL = url
        return _CACHED_CLIENT


def check_redis_limit(key: str, limit: int, window_sec: int) -> tuple[bool, int] | None:
    """Check rate limit in Redis.

    Returns ``(allowed, retry_after_sec)``, or ``None`` when Redis is not configured
    or unavailable (caller must fall back to local bounded limiter — never bypass).
    """
    client = _get_redis_client()
    if client is None:
        return None
    try:
        count, ttl = client.eval(_LUA_FIXED_WINDOW, 1, f"mirage:rl:{key}", int(window_sec))
        count_i = int(count)
        retry_after = max(1, int(ttl) if int(ttl) > 0 else int(window_sec))
        return (count_i <= limit, retry_after)
    except Exception:
        # Fail back to local bounded limiter; never bypass rate limiting on Redis errors.
        return None
