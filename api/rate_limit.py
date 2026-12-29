"""Optional Redis-backed distributed rate limiting with atomic Lua fixed window."""
from __future__ import annotations

import os
import threading
from urllib.parse import urlparse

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

# Read-only peek: never increments.  Returns {count, ttl}; a key with no
# expiry reports ttl=-1 and the caller treats the window as full-length.
_LUA_PEEK = """
local current = redis.call('GET', KEYS[1])
if not current then
    return {0, -2}
end
return {tonumber(current) or 0, redis.call('TTL', KEYS[1])}
"""

_CLIENT_LOCK = threading.Lock()
_CACHED_URL = ""
_CACHED_CLIENT = None
_CACHED_INVALID_URL = ""
MAX_KEY_CHARS = 256


def redis_url_is_valid(url: str) -> bool:
    """Strict syntactic validation; an invalid URL must never reach redis-py
    (which raises ValueError for e.g. a bad port) nor silently disable limits."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        return False
    if any(ord(c) < 33 or ord(c) == 127 for c in url):
        return False
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in ("redis", "rediss") or not parsed.hostname:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if parsed.query or parsed.fragment:
        return False
    # Path, when present, is the numeric DB index only.
    if parsed.path not in ("", "/") and not (
        parsed.path.startswith("/") and parsed.path[1:].isdigit()
        and int(parsed.path[1:]) <= 1024
    ):
        return False
    return True


def _get_redis_client():
    """Return a cached Redis client when MIRAGE_REDIS_URL is set and valid.

    Returns None (caller falls back to the bounded local limiter, or fails
    closed in strict profiles) for unset/invalid URLs and a missing package;
    never raises for malformed configuration.
    """
    global _CACHED_URL, _CACHED_CLIENT, _CACHED_INVALID_URL
    url = os.getenv("MIRAGE_REDIS_URL", "").strip()
    if not url:
        return None
    if not redis_url_is_valid(url):
        with _CLIENT_LOCK:
            _CACHED_INVALID_URL = url
        return None
    with _CLIENT_LOCK:
        if _CACHED_URL == url and _CACHED_CLIENT is not None:
            return _CACHED_CLIENT
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError:
            return None
        try:
            new_client = redis.from_url(
                url,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
                health_check_interval=30,
                retry_on_timeout=False,
            )
        except Exception:
            _CACHED_INVALID_URL = url
            return None
        old_client = _CACHED_CLIENT
        _CACHED_CLIENT = new_client
        _CACHED_URL = url
        if old_client is not None:
            try:
                old_client.close()
            except Exception:
                pass
        return _CACHED_CLIENT


def _validate(key, limit, window_sec):
    if not isinstance(key, str) or not key or len(key) > MAX_KEY_CHARS:
        return None
    if any(ord(c) < 33 or ord(c) == 127 for c in key):
        return None
    if isinstance(limit, bool) or isinstance(window_sec, bool):
        return None
    try:
        limit_i = int(limit)
        window_i = int(window_sec)
    except (TypeError, ValueError, OverflowError):
        return None
    if not (1 <= limit_i <= 100000) or not (1 <= window_i <= 86400):
        return None
    return limit_i, window_i


def _run_lua(script, key, window_i, limit_i):
    client = _get_redis_client()
    if client is None:
        return None
    try:
        count, ttl = client.eval(script, 1, f"mirage:rl:{key}", window_i)
        count_i = int(count)
        ttl_i = int(ttl)
        if count_i < 0:
            return None
        retry_after = ttl_i if 0 < ttl_i <= window_i else window_i
        return (count_i <= limit_i, max(1, retry_after), count_i)
    except Exception:
        # Fail back to local bounded limiter; never bypass rate limiting on Redis errors.
        return None


def check_redis_limit(key: str, limit: int, window_sec: int) -> tuple[bool, int] | None:
    """Increment and check rate limit in Redis.

    Returns ``(allowed, retry_after_sec)``, or ``None`` when Redis is not configured
    or unavailable (caller must fall back to local bounded limiter — never bypass).
    Invalid limit/window/key inputs also return ``None`` so the caller applies
    its bounded local limiter rather than an unbounded Redis window.
    """
    valid = _validate(key, limit, window_sec)
    if valid is None:
        return None
    limit_i, window_i = valid
    result = _run_lua(_LUA_FIXED_WINDOW, key, window_i, limit_i)
    if result is None:
        return None
    allowed, retry_after, _count = result
    # The increment that crosses the limit is the (limit+1)-th request.
    return (allowed, retry_after)


def peek_redis_limit(key: str, limit: int, window_sec: int) -> tuple[bool, int] | None:
    """Read-only check: is ``key`` already at/over ``limit`` (without counting)?

    Used to reject already-locked-out clients before expensive credential
    verification.  ``allowed`` is False once count >= limit, matching the
    local peek semantics.  Returns None when Redis is unset/invalid/down.
    """
    valid = _validate(key, limit, window_sec)
    if valid is None:
        return None
    limit_i, window_i = valid
    result = _run_lua(_LUA_PEEK, key, window_i, limit_i)
    if result is None:
        return None
    _allowed, retry_after, count_i = result
    return (count_i < limit_i, retry_after)
