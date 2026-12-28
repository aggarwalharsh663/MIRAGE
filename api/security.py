"""Central authentication, RBAC authorization, CSRF protection, and strict tool allowlist."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from fastapi import HTTPException, Request

from config import BASE_DIR

_SEC_LOG = logging.getLogger("mirage.security")

# Ephemeral per-process CSPRNG fallback when MIRAGE_SESSION_SECRET is unset.
# Never hardcode a static secret fallback.
_EPHEMERAL_SECRET = secrets.token_bytes(32)
_EPHEMERAL_LAUNCH_TOKEN = secrets.token_urlsafe(32)

SESSION_COOKIE_NAME = "mirage_session"
CSRF_HEADER_NAME = "x-csrf-token"
DEFAULT_TTL_SECONDS = 3600
CSRF_TTL_SECONDS = 3600

# Strict localhost defaults: only the demo port is trusted. Portless
# localhost/127.0.0.1 would also trust any other local service on port 80.
DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset({
    "127.0.0.1:8000",
    "localhost:8000",
    "[::1]:8000",
})
DEFAULT_ALLOWED_ORIGINS: frozenset[str] = frozenset({
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://[::1]:8000",
})
MAX_TOKEN_CHARS = 8192
MAX_TTL_SECONDS = 86400
MAX_REVOCATION_ENTRIES = 10000
MAX_REVOCATION_FILE_BYTES = 4 * 1024 * 1024
# Shared/generic subjects must never double as a tenant: every holder of a
# shared env credential would otherwise land in the same tenant.
_GENERIC_SUBJECTS: frozenset[str] = frozenset({
    "api-token", "operator", "operator-launch", "browser-session",
})

_REVOKED_LOCK = threading.RLock()
_REVOKED_SESSIONS: dict[str, float] = {}
_REVOKED_TOKENS: dict[str, float] = {}
_CACHED_SIGNING_KEYS: dict[str, bytes] = {}

# Least-privilege scopes for the interactive local browser UI session.
DEFAULT_UI_SCOPES: tuple[str, ...] = ("read", "execute", "audit", "reset")
ALL_SCOPES: frozenset[str] = frozenset({"read", "execute", "audit", "tools:write", "reset"})

# Explicit, fail-closed endpoint permission map. Any non-public route missing
# from this map is denied by default.
PUBLIC_GET_PATHS: frozenset[str] = frozenset({"/", "/health"})

ENDPOINT_PERMISSIONS: list[tuple[str, re.Pattern[str], str]] = [
    ("GET", re.compile(r"^/api/csrf$"), "csrf"),
    ("POST", re.compile(r"^/api/auth/logout$"), "csrf"),
    ("GET", re.compile(r"^/api/tools$"), "read"),
    ("GET", re.compile(r"^/runs$"), "read"),
    ("GET", re.compile(r"^/runs/\d+$"), "read"),
    ("GET", re.compile(r"^/runs/\d+/events$"), "read"),
    ("POST", re.compile(r"^/api/monitor$"), "execute"),
    ("POST", re.compile(r"^/api/hunt$"), "execute"),
    ("POST", re.compile(r"^/runs$"), "execute"),
    ("POST", re.compile(r"^/tools$"), "tools:write"),
    ("POST", re.compile(r"^/api/audit$"), "audit"),
    ("POST", re.compile(r"^/api/audit/minimal$"), "audit"),
    ("POST", re.compile(r"^/api/reset$"), "reset"),
]

STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


_TENANT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def deployment_profile() -> str:
    """Return validated deployment profile ('local', 'multi-tenant', or 'external')."""
    from core.runner import deployment_profile as _dp
    return _dp()


def validate_deployment_config() -> dict[str, object]:
    """Fail-closed preflight checks for external and multi-tenant deployments."""
    profile = deployment_profile()
    errors: list[str] = []
    warnings: list[str] = []
    # Checks that apply in every profile: an explicitly dangerous value must
    # fail closed even locally instead of being silently ignored/clamped.
    import ipaddress as _ip
    for _var in ("MIRAGE_ALLOWED_HOSTS", "MIRAGE_ALLOWED_ORIGINS"):
        if "*" in os.getenv(_var, ""):
            errors.append(f"{_var} must not contain wildcards ('*')")
    _proxies = os.getenv("MIRAGE_TRUSTED_PROXIES", "").strip()
    if _proxies:
        for _part in _proxies.split(","):
            _tok = _part.strip()
            if not _tok:
                errors.append("MIRAGE_TRUSTED_PROXIES contains an empty entry")
                break
            try:
                _net = _ip.ip_network(_tok, strict=False)
            except ValueError:
                errors.append(f"MIRAGE_TRUSTED_PROXIES contains invalid CIDR: {_tok!r}")
                break
            if _net.prefixlen == 0:
                errors.append("MIRAGE_TRUSTED_PROXIES must not trust all proxies (0.0.0.0/0 or ::/0)")
                break
    for _var, _hi in (
        ("MIRAGE_RATE_LIMIT_AUTH", 10000), ("MIRAGE_RATE_LIMIT_AUTH_FAIL", 10000),
        ("MIRAGE_RATE_LIMIT_RUNS", 10000), ("MIRAGE_RATE_LIMIT_TOOLS", 10000),
        ("MIRAGE_RATE_LIMIT_READ", 100000), ("MIRAGE_RATE_LIMIT_RESET", 10000),
        ("MIRAGE_MAX_RATE_BUCKETS", 100000),
    ):
        _raw = os.getenv(_var, "").strip()
        if _raw:
            try:
                _val = int(_raw)
            except ValueError:
                errors.append(f"{_var} must be a positive integer")
                continue
            if not (1 <= _val <= _hi):
                errors.append(f"{_var} must be between 1 and {_hi}")
    for _var in ("MIRAGE_API_TOKEN", "MIRAGE_LAUNCH_TOKEN"):
        _tok = os.getenv(_var, "")
        if _tok and len(_tok) < 16:
            (errors if profile != "local" else warnings).append(
                f"{_var} is shorter than 16 characters"
            )
        if profile != "local" and _tok and len(_tok) < 32:
            errors.append(f"{_var} must be >= 32 chars in strict profiles")
    if profile == "local":
        if errors:
            raise RuntimeError(
                "MIRAGE_DEPLOYMENT_PROFILE='local' failed security preflight checks: "
                + "; ".join(errors)
            )
        return {"profile": profile, "strict": False, "warnings": warnings}
    if profile == "multi-tenant" and os.getenv("MIRAGE_ALLOW_GLOBAL_RESET", "").strip() == "1":
        errors.append(
            "MIRAGE_ALLOW_GLOBAL_RESET=1 is not allowed in multi-tenant profile "
            "(global reset crosses tenant boundaries)"
        )
    _api_scopes = os.getenv("MIRAGE_API_SCOPES", "").strip()
    if _api_scopes:
        try:
            validate_scopes([x.strip() for x in _api_scopes.split(",") if x.strip()])
        except ValueError:
            errors.append("MIRAGE_API_SCOPES contains an invalid scope")

    sess_secret = os.getenv("MIRAGE_SESSION_SECRET", "")
    if len(sess_secret) < 32:
        errors.append("MIRAGE_SESSION_SECRET (must be >= 32 chars)")
    elif len(set(sess_secret)) < 8:
        errors.append("MIRAGE_SESSION_SECRET (too low entropy / repeated characters)")

    db_key = os.getenv("MIRAGE_DB_KEY", "")
    db_key_file = os.getenv("MIRAGE_DB_KEY_FILE", "").strip()
    if db_key and db_key_file:
        errors.append("Configure only one of MIRAGE_DB_KEY or MIRAGE_DB_KEY_FILE, not both")
    elif db_key:
        if len(db_key) < 32:
            errors.append("MIRAGE_DB_KEY (must be >= 32 chars)")
        elif len(set(db_key)) < 8:
            errors.append("MIRAGE_DB_KEY (too low entropy / repeated characters)")
        if sess_secret and hmac.compare_digest(sess_secret, db_key):
            errors.append("MIRAGE_DB_KEY must differ from MIRAGE_SESSION_SECRET")
    elif db_key_file:
        from core import secrets_store
        kp = Path(db_key_file)
        if not kp.is_file():
            errors.append(f"MIRAGE_DB_KEY_FILE does not exist: {db_key_file!r}")
        else:
            try:
                secrets_store.validate_secret_file(kp)
                raw_file_key = secrets_store.load_or_create_hex_key(kp, min_bytes=32)
                if sess_secret and hmac.compare_digest(raw_file_key, hashlib.sha256(sess_secret.encode("utf-8")).digest()):
                    errors.append("MIRAGE_DB_KEY_FILE key must differ from sha256(MIRAGE_SESSION_SECRET)")
            except Exception as exc:
                errors.append(f"MIRAGE_DB_KEY_FILE invalid: {type(exc).__name__}")
    else:
        errors.append("MIRAGE_DB_KEY (>= 32 chars) or MIRAGE_DB_KEY_FILE")

    redis_url = os.getenv("MIRAGE_REDIS_URL", "").strip()
    if not redis_url:
        errors.append("MIRAGE_REDIS_URL (distributed rate limiting required)")
    else:
        parsed_redis = urlparse(redis_url)
        try:
            redis_port = parsed_redis.port
        except ValueError:
            redis_port = -1
        if (
            parsed_redis.scheme not in ("redis", "rediss")
            or not parsed_redis.hostname
            or (redis_port is not None and not (1 <= redis_port <= 65535))
        ):
            errors.append("MIRAGE_REDIS_URL must be a valid redis:// or rediss:// URL with hostname and valid port")
        elif parsed_redis.scheme == "redis" and os.getenv("MIRAGE_ALLOW_INSECURE_REDIS", "").strip() != "1":
            errors.append("MIRAGE_REDIS_URL must use rediss:// (TLS) in strict profile (or set MIRAGE_ALLOW_INSECURE_REDIS=1)")
        if parsed_redis.query or parsed_redis.fragment:
            errors.append("MIRAGE_REDIS_URL must not contain a query string or fragment")
        try:
            import redis as _redis_pkg  # noqa: F401
        except ImportError:
            errors.append("redis package is required in strict profiles (install requirements.txt)")

    if os.getenv("MIRAGE_COOKIE_SECURE", "").strip() != "1":
        errors.append("MIRAGE_COOKIE_SECURE=1 (HTTPS-only cookies required)")

    raw_hosts = os.getenv("MIRAGE_ALLOWED_HOSTS", "").strip()
    _host_re = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*$")
    _all_num_dot_re = re.compile(r"^[0-9.]+$")

    def _valid_hostname(name: str) -> bool:
        import ipaddress
        if not name or name.endswith("."):
            return False
        if ":" in name:
            try:
                ipaddress.ip_address(name)
                return True
            except ValueError:
                return False
        if _all_num_dot_re.match(name):
            try:
                ipaddress.IPv4Address(name)
                return True
            except ValueError:
                return False
        if len(name) > 253 or any(not (1 <= len(lbl) <= 63) for lbl in name.split(".")):
            return False
        return bool(_host_re.match(name))

    if not raw_hosts:
        errors.append("MIRAGE_ALLOWED_HOSTS (explicit host allowlist required)")
    else:
        hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]
        if not hosts or any("*" in h for h in hosts):
            errors.append("MIRAGE_ALLOWED_HOSTS must not contain wildcards ('*')")
        else:
            for h in hosts:
                if any(ch in h for ch in ("@", "?", "#", "/", "\\")) or "://" in h or any(c.isspace() for c in h):
                    errors.append(f"MIRAGE_ALLOWED_HOSTS contains invalid host: {h!r}")
                    break
                if h.endswith(":"):
                    errors.append(f"MIRAGE_ALLOWED_HOSTS contains empty explicit port: {h!r}")
                    break
                try:
                    ph = urlparse(f"https://{h}")
                    h_port = ph.port
                    h_name = ph.hostname or ""
                except ValueError:
                    errors.append(f"MIRAGE_ALLOWED_HOSTS contains invalid host or port: {h!r}")
                    break
                if (
                    not _valid_hostname(h_name)
                    or (h_port is not None and not (1 <= h_port <= 65535))
                ):
                    errors.append(f"MIRAGE_ALLOWED_HOSTS contains invalid host syntax: {h!r}")
                    break

    raw_origins = os.getenv("MIRAGE_ALLOWED_ORIGINS", "").strip()
    if not raw_origins:
        errors.append("MIRAGE_ALLOWED_ORIGINS (explicit origin allowlist required)")
    else:
        origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
        if not origins or any("*" in o for o in origins):
            errors.append("MIRAGE_ALLOWED_ORIGINS must not contain wildcards ('*')")
        else:
            for o in origins:
                try:
                    po = urlparse(o)
                    o_port = po.port
                    o_host = po.hostname or ""
                except ValueError:
                    errors.append(f"MIRAGE_ALLOWED_ORIGINS contains invalid origin host or port: {o!r}")
                    break
                if (
                    po.scheme != "https"
                    or (po.netloc or "").endswith(":")
                    or not _valid_hostname(o_host)
                    or (o_port is not None and not (1 <= o_port <= 65535))
                    or po.path not in ("", "/")
                    or po.query
                    or po.fragment
                    or po.username
                    or po.password
                ):
                    errors.append(f"MIRAGE_ALLOWED_ORIGINS contains invalid origin (must be https://host[:port]): {o!r}")
                    break

    if errors:
        raise RuntimeError(
            f"MIRAGE_DEPLOYMENT_PROFILE={profile!r} failed security preflight checks: "
            + "; ".join(errors)
        )
    return {"profile": profile, "strict": True, "warnings": warnings}


def validate_tenant_id(tenant: str) -> str:
    """Validate an explicit tenant ID at issuance; reject malformed, empty, path-like, or reserved values."""
    if not isinstance(tenant, str):
        raise ValueError("tenant ID must be a string")
    cleaned = tenant.strip()
    if not cleaned:
        raise ValueError("tenant ID must not be empty")
    if cleaned != tenant:
        raise ValueError("tenant ID must not have leading or trailing whitespace")
    if cleaned.lower() == "default":
        raise ValueError("tenant ID 'default' is reserved")
    if cleaned.lower().startswith("h-"):
        raise ValueError("tenant ID prefix 'h-' is reserved for internal fallback identifiers")
    if not _TENANT_ID_RE.match(cleaned):
        raise ValueError(
            "invalid tenant ID (allowed: 1-64 chars matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$)"
        )
    return cleaned


def principal_tenant(principal: dict | None) -> str:
    """Derive a collision-free validated tenant ID from an authenticated principal (fail closed).

    Never returns the reserved ``'default'`` tenant from missing principals or untrusted claims.
    """
    if not isinstance(principal, dict):
        raise PermissionError("authenticated principal required for tenant resolution")
    raw_val = principal.get("tenant")
    if not (isinstance(raw_val, str) and raw_val.strip()):
        # Subject fallback only for a specific (non-shared) subject; generic
        # subjects belong to shared env credentials and must fail closed.
        sub = principal.get("sub")
        raw_val = sub if isinstance(sub, str) and sub.strip().lower() not in _GENERIC_SUBJECTS else None
    if not isinstance(raw_val, str) or not raw_val.strip():
        raise PermissionError(
            "authenticated principal missing tenant identity "
            "(mint a token with an explicit --tenant for strict profiles)"
        )
    if len(raw_val) > 256:
        raise PermissionError("authenticated principal tenant identity too long")
    raw = raw_val.strip()
    if raw.lower() == "default":
        raise PermissionError("reserved tenant ID 'default' cannot be derived from claims")
    if _TENANT_ID_RE.match(raw) and not raw.lower().startswith("h-"):
        return raw
    return "h-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:22]


def _session_secret_path() -> Path:
    from core import secrets_store
    return secrets_store.resolve_secret_path(
        "session_secret",
        env_var="MIRAGE_SESSION_SECRET_FILE",
    )


def _signing_key() -> bytes:
    env_secret = os.getenv("MIRAGE_SESSION_SECRET", "")
    if env_secret:
        if len(env_secret) < 16:
            raise RuntimeError("MIRAGE_SESSION_SECRET must be at least 16 characters")
        return hashlib.sha256(env_secret.encode("utf-8")).digest()
    from core import secrets_store
    key_path = _session_secret_path()
    cache_key = str(key_path)
    with _REVOKED_LOCK:
        if cache_key in _CACHED_SIGNING_KEYS and key_path.is_file():
            return _CACHED_SIGNING_KEYS[cache_key]
        key_bytes = secrets_store.load_or_create_hex_key(key_path, min_bytes=32)
        _CACHED_SIGNING_KEYS[cache_key] = key_bytes
        return key_bytes


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign_payload(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = _b64e(raw)
    sig = hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64e(sig)}"


def _verify_signed_blob(token: str) -> dict | None:
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS or token.count(".") != 1:
        return None
    body, sig_b64 = token.split(".", 1)
    if not body or not sig_b64:
        return None
    expected_sig = hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest()
    try:
        actual_sig = _b64d(sig_b64)
    except Exception:
        return None
    if not hmac.compare_digest(actual_sig, expected_sig):
        return None
    try:
        payload = json.loads(_b64d(body).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= time.time():
        return None
    if exp > time.time() + MAX_TTL_SECONDS + 300:
        return None  # no credential we issue lives longer than MAX_TTL_SECONDS
    iat = payload.get("iat")
    if iat is not None and (isinstance(iat, bool) or not isinstance(iat, (int, float))):
        return None
    return payload


def validate_scopes(scopes: Iterable[str] | None) -> list[str]:
    """Validate non-empty scope list against ALL_SCOPES; reject missing/unknown/malformed scopes."""
    if scopes is None or isinstance(scopes, (str, bytes)):
        raise ValueError("scopes must be a non-empty iterable of scope strings")
    cleaned: list[str] = []
    for s in scopes:
        if not isinstance(s, str) or not s or s not in ALL_SCOPES:
            raise ValueError(f"invalid or unknown scope: {s!r}")
        if s not in cleaned:
            cleaned.append(s)
    if not cleaned:
        raise ValueError("at least one valid scope is required")
    return sorted(cleaned)


class SecurityStateError(RuntimeError):
    """Raised when credential or revocation state is corrupted or unsafe."""


class RevocationStoreError(SecurityStateError):
    """Raised when revocations.json fails integrity or schema validation."""


def _revocations_path() -> Path:
    from core import secrets_store
    return secrets_store.resolve_secret_path(
        "revocations.json",
        env_var="MIRAGE_REVOCATIONS_FILE",
    )


def _acquire_file_lock(lock_path: Path, timeout: float = 5.0):
    from core import secrets_store
    secrets_store.ensure_private_dir(lock_path.parent)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            if time.monotonic() >= deadline:
                os.close(fd)
                raise TimeoutError(f"timed out locking revocation store: {lock_path}")
            time.sleep(0.01)


def _release_file_lock(fd: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(fd)


def _revocation_hmac(state: dict) -> str:
    body = json.dumps(
        {
            "version": 2,
            "seq": int(state["seq"]),
            "min_iat": float(state["min_iat"]),
            "jti": state["jti"],
            "sid": state["sid"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_signing_key(), body, hashlib.sha256).hexdigest()


def _read_revocations_locked(path: Path) -> dict:
    from core import secrets_store
    secrets_store.validate_secret_file(path)
    if not path.exists():
        return {"version": 2, "seq": 0, "min_iat": 0.0, "jti": {}, "sid": {}}
    if path.stat().st_size > MAX_REVOCATION_FILE_BYTES:
        raise RevocationStoreError("revocation store too large")
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        raise RevocationStoreError("revocation store is empty/truncated")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RevocationStoreError("corrupted revocation store JSON") from exc
    if not isinstance(data, dict):
        raise RevocationStoreError("corrupted revocation store")

    if "version" in data:
        if data.get("version") != 2:
            raise RevocationStoreError("unsupported revocation store version")
        seq = data.get("seq")
        min_iat = data.get("min_iat", 0.0)
        jti_map = data.get("jti")
        sid_map = data.get("sid")
        mac = data.get("hmac")
        if (
            not isinstance(seq, int)
            or isinstance(seq, bool)
            or seq < 0
            or not isinstance(min_iat, (int, float))
            or isinstance(min_iat, bool)
            or min_iat < 0
            or not isinstance(jti_map, dict)
            or not isinstance(sid_map, dict)
            or not isinstance(mac, str)
        ):
            raise RevocationStoreError("corrupted revocation store schema")
        try:
            norm = {
                "version": 2,
                "seq": seq,
                "min_iat": float(min_iat),
                "jti": {str(k): float(v) for k, v in jti_map.items()},
                "sid": {str(k): float(v) for k, v in sid_map.items()},
            }
        except (TypeError, ValueError) as exc:
            raise RevocationStoreError("corrupted revocation store entries") from exc
        if len(norm["jti"]) + len(norm["sid"]) > MAX_REVOCATION_ENTRIES:
            raise RevocationStoreError("revocation store has too many entries")
        if not hmac.compare_digest(mac, _revocation_hmac(norm)):
            raise RevocationStoreError("revocation store HMAC verification failed")
        return norm

    # Legacy v1 format (only jti/sid dicts)
    if not set(data.keys()).issubset({"jti", "sid"}):
        raise RevocationStoreError("corrupted revocation store keys")
    jti_map = data.get("jti", {})
    sid_map = data.get("sid", {})
    if not isinstance(jti_map, dict) or not isinstance(sid_map, dict):
        raise RevocationStoreError("corrupted revocation store maps")
    try:
        return {
            "version": 2,
            "seq": 0,
            "min_iat": 0.0,
            "jti": {str(k): float(v) for k, v in jti_map.items()},
            "sid": {str(k): float(v) for k, v in sid_map.items()},
        }
    except (TypeError, ValueError) as exc:
        raise RevocationStoreError("corrupted revocation store values") from exc


def _write_revocations_locked(path: Path, state: dict) -> None:
    from core import secrets_store
    payload = {
        "version": 2,
        "seq": int(state["seq"]),
        "min_iat": float(state["min_iat"]),
        "jti": state["jti"],
        "sid": state["sid"],
    }
    payload["hmac"] = _revocation_hmac(payload)
    secrets_store.atomic_write_secret(path, (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))


def _mutate_revocations(kind: str, ident: str, exp: float | None = None) -> None:
    if not isinstance(ident, str) or not ident or len(ident) > 256:
        raise RevocationStoreError("invalid revocation identifier")
    path = _revocations_path()
    lock_path = path.parent / f".{path.name}.lock"
    with _REVOKED_LOCK:
        fd = _acquire_file_lock(lock_path)
        try:
            state = _read_revocations_locked(path)
            now = time.time()
            # Prune only entries whose associated credentials are already expired.
            state["jti"] = {k: v for k, v in state["jti"].items() if v > now}
            state["sid"] = {k: v for k, v in state["sid"].items() if v > now}
            ttl_exp = float(exp) if exp is not None and float(exp) > now else (now + DEFAULT_TTL_SECONDS * 24)
            if ident not in state[kind] and len(state["jti"]) + len(state["sid"]) >= MAX_REVOCATION_ENTRIES:
                raise RevocationStoreError(
                    "revocation store full; run recover-revocations to invalidate prior credentials"
                )
            state[kind][ident] = max(state[kind].get(ident, 0.0), ttl_exp)
            state["seq"] = int(state.get("seq", 0)) + 1
            _write_revocations_locked(path, state)
        finally:
            _release_file_lock(fd)


def recover_revocations_store(*, backup: bool = True) -> dict:
    """Safely recover a corrupted revocation store by backing it up and advancing min_iat."""
    from core import secrets_store
    path = _revocations_path()
    lock_path = path.parent / f".{path.name}.lock"
    with _REVOKED_LOCK:
        fd = _acquire_file_lock(lock_path)
        try:
            backup_path = None
            if path.exists() and not path.is_symlink() and backup:
                backup_path = path.parent / f"{path.name}.corrupt.{int(time.time())}.{secrets.token_hex(4)}"
                secrets_store.atomic_write_secret(backup_path, path.read_bytes())
            now = time.time()
            fresh = {"version": 2, "seq": 1, "min_iat": now, "jti": {}, "sid": {}}
            _write_revocations_locked(path, fresh)
            log_security_event("revocation_store_recovered", f"min_iat={now:.3f}")
            return {
                "recovered": True,
                "seq": 1,
                "min_iat": now,
                "backup_path": str(backup_path) if backup_path else None,
            }
        finally:
            _release_file_lock(fd)


def _prune_mem_revocations(now: float | None = None) -> None:
    ts = now if now is not None else time.time()
    for store in (_REVOKED_TOKENS, _REVOKED_SESSIONS):
        expired = [k for k, exp in store.items() if exp <= ts]
        for k in expired:
            del store[k]
        # Bound memory; evicting soonest-to-expire is safe because the
        # on-disk revocation store is still consulted on every verify.
        while len(store) > MAX_REVOCATION_ENTRIES:
            del store[min(store, key=store.get)]


def _is_revoked(kind: str, ident: str | None, *, iat: float | int | None = None) -> bool:
    if not ident:
        return False
    mem_map = _REVOKED_TOKENS if kind == "jti" else _REVOKED_SESSIONS
    with _REVOKED_LOCK:
        _prune_mem_revocations()
        if ident in mem_map:
            return True
    try:
        path = _revocations_path()
        if not path.exists():
            return False
        state = _read_revocations_locked(path)
        min_iat = float(state.get("min_iat", 0.0))
        if min_iat > 0.0 and iat is not None and float(iat) < min_iat:
            return True
        exp = state[kind].get(ident)
        return exp is not None
    except Exception as exc:
        log_security_event("revocation_store_error", f"kind={kind} err={type(exc).__name__}")
        return True  # Fail closed if revocation store is corrupted/unreadable


def revoke_token(jti: str | None, exp: float | None = None) -> None:
    if not jti:
        return
    now = time.time()
    ttl_exp = float(exp) if exp is not None and float(exp) > now else (now + DEFAULT_TTL_SECONDS * 24)
    with _REVOKED_LOCK:
        _prune_mem_revocations(now)
        _REVOKED_TOKENS[jti] = max(_REVOKED_TOKENS.get(jti, 0.0), ttl_exp)
    _mutate_revocations("jti", jti, exp=ttl_exp)


def _validate_ttl(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("ttl_seconds must be an integer")
    if ttl_seconds > MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must not exceed {MAX_TTL_SECONDS} (24h)")
    return ttl_seconds


def _validate_subject(sub: str) -> str:
    if not isinstance(sub, str) or not sub.strip() or len(sub) > 128:
        raise ValueError("subject must be a non-empty string of at most 128 characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in sub):
        raise ValueError("subject must not contain control characters")
    return sub


def issue_token(
    sub: str,
    scopes: Iterable[str],
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    tenant: str | None = None,
    _allow_legacy_tenant: bool = False,
) -> str:
    """Issue a signed, expiring scoped bearer token with optional explicit tenant claim."""
    valid_scopes = validate_scopes(scopes)
    _validate_subject(sub)
    ttl_seconds = _validate_ttl(ttl_seconds)
    now_f = time.time()
    now = int(now_f)
    payload = {
        "typ": "bearer",
        "jti": secrets.token_urlsafe(16),
        "sub": sub,
        "scopes": valid_scopes,
        "iat": round(now_f, 6),
        "exp": now + int(ttl_seconds),
    }
    if tenant is not None:
        payload["tenant"] = str(tenant) if _allow_legacy_tenant else validate_tenant_id(tenant)
    return f"mirage_tok.{_sign_payload(payload)}"


def verify_bearer_token(raw_token: str) -> dict | None:
    """Verify either MIRAGE_API_TOKEN (if configured) or a signed mirage_tok."""
    if not isinstance(raw_token, str) or not raw_token or len(raw_token) > MAX_TOKEN_CHARS:
        return None
    configured = os.getenv("MIRAGE_API_TOKEN", "")
    if configured and hmac.compare_digest(raw_token, configured):
        # Least privilege default: read-only unless MIRAGE_API_SCOPES explicitly grants more.
        scopes_raw = os.getenv("MIRAGE_API_SCOPES", "read")
        raw_list = [s.strip() for s in scopes_raw.split(",") if s.strip()]
        try:
            valid_scopes = validate_scopes(raw_list)
        except ValueError:
            return None
        return {"sub": "api-token", "scopes": valid_scopes, "auth_type": "bearer"}
    if raw_token.startswith("mirage_tok."):
        payload = _verify_signed_blob(raw_token[len("mirage_tok."):])
        if payload and payload.get("typ") == "bearer":
            jti = payload.get("jti")
            if not isinstance(jti, str) or not (8 <= len(jti) <= 256):
                return None
            if not isinstance(payload.get("iat"), (int, float)):
                return None
            if _is_revoked("jti", jti, iat=payload.get("iat")):
                return None
            try:
                payload["scopes"] = validate_scopes(payload.get("scopes"))
            except ValueError:
                return None
            payload["auth_type"] = "bearer"
            return payload
    return None


def log_security_event(kind: str, detail: str) -> None:
    """Record a safe security event without exposing secrets or session tokens."""
    _SEC_LOG.warning("security_event=%s detail=%s", kind, detail)


def _operator_token_path(token_file: Path | str | None = None) -> Path:
    from core import secrets_store
    if token_file is not None:
        p = secrets_store.validate_secret_location(Path(token_file), env_var="token_file")
        secrets_store.validate_secret_file(p)
        return p
    return secrets_store.resolve_secret_path(
        "operator_token.json",
        env_var="MIRAGE_OPERATOR_TOKEN_FILE",
        legacy_filename=".operator_token",
    )


def _extract_jti_from_corrupt_wrapper(path: Path) -> tuple[str | None, float | None]:
    """Best-effort extraction of (jti, exp) from a partially corrupt operator token wrapper."""
    import re as _re
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    # 1. Try JSON dict fields even if signature/scopes are invalid
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            if isinstance(data.get("jti"), str) and data["jti"]:
                exp_v = data.get("exp")
                return data["jti"], (float(exp_v) if isinstance(exp_v, (int, float)) else None)
            tok = data.get("token")
            if isinstance(tok, str) and tok.startswith("mirage_tok.") and tok.count(".") == 2:
                body = tok.split(".", 2)[1]
                p = json.loads(_b64d(body))
                if isinstance(p, dict) and isinstance(p.get("jti"), str) and p["jti"]:
                    exp_v = p.get("exp")
                    return p["jti"], (float(exp_v) if isinstance(exp_v, (int, float)) else None)
    except Exception:
        pass
    # 2. Fallback regex for embedded mirage_tok.<payload>.<sig> or "jti":"..."
    m_tok = _re.search(r"mirage_tok\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+", raw)
    if m_tok:
        try:
            p = json.loads(_b64d(m_tok.group(1)))
            if isinstance(p, dict) and isinstance(p.get("jti"), str) and p["jti"]:
                exp_v = p.get("exp")
                return p["jti"], (float(exp_v) if isinstance(exp_v, (int, float)) else None)
        except Exception:
            pass
    m_jti = _re.search(r'"jti"\s*:\s*"([^"\\]+)"', raw)
    if m_jti:
        return m_jti.group(1), None
    return None, None


def _invalidate_existing_wrapper_locked(path: Path) -> bool:
    """Revoke any existing or partially corrupt operator token wrapper; fail closed if unrecoverable."""
    if not path.exists():
        return False
    if path.is_symlink():
        raise PermissionError(f"refusing symlink operator token file: {path}")
    old = load_operator_token_file(path)
    if old and old.get("jti"):
        revoke_token(old["jti"], exp=old.get("exp"))
        return True
    # Wrapper is malformed/unverifiable: extract jti if possible, else fail closed.
    jti, exp = _extract_jti_from_corrupt_wrapper(path)
    if jti:
        revoke_token(jti, exp=exp)
        log_security_event("corrupt_wrapper_jti_revoked", f"jti={jti[:8]}")
        return True
    log_security_event("corrupt_wrapper_unrecoverable", f"path={path.name}")
    raise SecurityStateError(
        f"corrupt operator token wrapper at {path.name}; cannot verify or extract token jti for revocation. "
        "Run 'python -m api.security recover-revocations' to invalidate all prior tokens and reset security state."
    )


def load_operator_token_file(token_file: Path | str | None = None) -> dict | None:
    """Load and verify an existing file-backed operator token without logging its value."""
    path = _operator_token_path(token_file)
    try:
        if not path.is_file() or path.is_symlink():
            return None
        if os.name != "nt" and (path.stat().st_mode & 0o077) != 0:
            log_security_event("insecure_token_file_perms", f"path={path.name}")
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("token"), str):
        return None
    principal = verify_bearer_token(data["token"])
    if principal is None:
        return None
    return {
        "token": data["token"],
        "sub": principal.get("sub", "operator"),
        "tenant": principal.get("tenant"),
        "scopes": list(principal["scopes"]),
        "jti": principal.get("jti", ""),
        "exp": principal.get("exp"),
        "path": str(path),
    }


def provision_operator_token(
    scopes: Iterable[str] = DEFAULT_UI_SCOPES,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    token_file: Path | str | None = None,
    overwrite: bool = False,
    tenant: str | None = None,
    _allow_legacy_tenant: bool = False,
) -> dict:
    """Provision a scoped, expiring operator token into a 0600 file (race-safe)."""
    valid_scopes = validate_scopes(scopes)
    from core import secrets_store
    path = _operator_token_path(token_file)
    secrets_store.ensure_private_dir(path.parent)
    tok = issue_token(
        "operator",
        valid_scopes,
        ttl_seconds=ttl_seconds,
        tenant=tenant,
        _allow_legacy_tenant=_allow_legacy_tenant,
    )
    info = verify_bearer_token(tok)
    if info is None:
        raise RevocationStoreError("cannot verify newly provisioned token; revocation store may be corrupted")
    record = {
        "token": tok,
        "sub": "operator",
        "scopes": valid_scopes,
        "jti": info["jti"],
        "exp": info["exp"],
    }
    if tenant is not None:
        record["tenant"] = str(tenant) if _allow_legacy_tenant else validate_tenant_id(tenant)
    raw = json.dumps(record, indent=2) + "\n"

    lock_path = path.parent / f".{path.name}.lock"
    with _REVOKED_LOCK:
        lfd = _acquire_file_lock(lock_path)
        try:
            if not overwrite:
                try:
                    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    existing = load_operator_token_file(path)
                    if existing is not None:
                        return {**existing, "created": False}
                    # Existing file is invalid/expired/corrupt: must invalidate or fail closed!
                    _invalidate_existing_wrapper_locked(path)
                    overwrite = True
                else:
                    try:
                        os.write(fd, raw.encode("utf-8"))
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    try:
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
                    return {**record, "path": str(path), "created": True}

            # Atomic replacement (rotation or replacing invalidated file)
            _invalidate_existing_wrapper_locked(path)
            tmp_path = path.parent / f".tmp_{secrets.token_hex(8)}"
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, raw.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, path)
            return {**record, "path": str(path), "created": True}
        finally:
            _release_file_lock(lfd)


def rotate_operator_token(
    scopes: Iterable[str] = DEFAULT_UI_SCOPES,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    token_file: Path | str | None = None,
    tenant: str | None = None,
) -> dict:
    """Revoke any existing file-backed operator token and atomically issue a new one."""
    eff_tenant = tenant
    legacy_preserve = False
    if eff_tenant is None:
        existing = load_operator_token_file(token_file)
        if existing and existing.get("tenant"):
            eff_tenant = str(existing["tenant"])
            if eff_tenant.strip().lower() == "default":
                raise ValueError(
                    "cannot preserve reserved 'default' tenant during rotation; supply an explicit --tenant"
                )
            # Grandfather non-default pre-validation legacy tenant IDs (e.g., 'h-abc123') during rotate.
            legacy_preserve = eff_tenant.strip().lower().startswith("h-")
    return provision_operator_token(
        scopes=scopes,
        ttl_seconds=ttl_seconds,
        token_file=token_file,
        overwrite=True,
        tenant=eff_tenant,
        _allow_legacy_tenant=legacy_preserve,
    )


def revoke_operator_token(token_file: Path | str | None = None) -> bool:
    """Revoke and delete the file-backed operator token if present (fail-closed on corrupt state)."""
    path = _operator_token_path(token_file)
    lock_path = path.parent / f".{path.name}.lock"
    with _REVOKED_LOCK:
        lfd = _acquire_file_lock(lock_path)
        try:
            if not path.exists():
                return False
            _invalidate_existing_wrapper_locked(path)
            path.unlink(missing_ok=True)
            return True
        finally:
            _release_file_lock(lfd)


def startup_auth_status() -> dict:
    """Return safe, secret-free startup authentication status metadata."""
    if os.getenv("MIRAGE_LAUNCH_TOKEN", ""):
        return {
            "configured": True,
            "mode": "env_launch_token",
            "scopes": sorted(DEFAULT_UI_SCOPES),
            "detail": "Operator auth configured via MIRAGE_LAUNCH_TOKEN (scopes=audit,execute,read,reset).",
        }
    api_tok = os.getenv("MIRAGE_API_TOKEN", "")
    if api_tok:
        scopes_raw = os.getenv("MIRAGE_API_SCOPES", "read")
        try:
            valid = validate_scopes([s.strip() for s in scopes_raw.split(",") if s.strip()])
            return {
                "configured": True,
                "mode": "env_api_token",
                "scopes": valid,
                "detail": f"Operator auth configured via MIRAGE_API_TOKEN (scopes={','.join(valid)}).",
            }
        except ValueError:
            return {
                "configured": False,
                "mode": "invalid_env_api_scopes",
                "scopes": [],
                "detail": "MIRAGE_API_TOKEN is set but MIRAGE_API_SCOPES is invalid; rejecting requests.",
            }
    file_info = load_operator_token_file()
    if file_info is not None:
        return {
            "configured": True,
            "mode": "file_token",
            "scopes": file_info["scopes"],
            "jti": file_info["jti"],
            "exp": file_info["exp"],
            "detail": f"Operator auth loaded from {Path(file_info['path']).name} (scopes={','.join(file_info['scopes'])}, jti={file_info['jti'][:8]}).",
        }
    return {
        "configured": False,
        "mode": "unconfigured",
        "scopes": [],
        "detail": "No operator token configured. Run 'python -m api.security provision --write-file --show' or set MIRAGE_LAUNCH_TOKEN.",
    }


def get_launch_token() -> str:
    """Return the operator launch token (from env, file-backed token, or per-process CSPRNG)."""
    env_tok = os.getenv("MIRAGE_LAUNCH_TOKEN", "")
    if env_tok:
        return env_tok
    file_info = load_operator_token_file()
    if file_info is not None:
        return file_info["token"]
    return _EPHEMERAL_LAUNCH_TOKEN


def authorize_session_bootstrap(raw_token: str) -> dict | None:
    """Validate an authorization token and return its exact non-escalating context.

    Credential types and monotonic scope rules:
    1. Signed bearer/file-backed tokens (`mirage_tok.*`) and `MIRAGE_API_TOKEN`
       always preserve ONLY their validated scopes (`read` stays `read`, regardless
       of whether the token came from the default operator-token file or elsewhere).
    2. Explicit environment launch credential (`MIRAGE_LAUNCH_TOKEN`) grants
       `DEFAULT_UI_SCOPES`.
    3. Per-process ephemeral fallback (`_EPHEMERAL_LAUNCH_TOKEN`) is only valid
       when neither `MIRAGE_LAUNCH_TOKEN` nor a file-backed operator token exists.
    """
    if not isinstance(raw_token, str) or not raw_token or len(raw_token) > MAX_TOKEN_CHARS:
        return None
    # 1. Signed bearer/file tokens and MIRAGE_API_TOKEN: always preserve exact validated scopes.
    principal = verify_bearer_token(raw_token)
    if principal is not None:
        raw_tenant = principal.get("tenant")
        if not raw_tenant:
            _sub = principal.get("sub")
            raw_tenant = _sub if isinstance(_sub, str) and _sub.strip().lower() not in _GENERIC_SUBJECTS else None
        return {
            "sub": str(principal.get("sub", "api-token")),
            "tenant": str(raw_tenant) if raw_tenant is not None else None,
            "scopes": list(principal["scopes"]),
            "credential_type": str(principal.get("auth_type", "bearer")),
            "parent_jti": principal.get("jti"),
        }
    # 2. Explicit environment launch credential.
    env_launch = os.getenv("MIRAGE_LAUNCH_TOKEN", "")
    if env_launch and hmac.compare_digest(raw_token, env_launch):
        return {
            "sub": "operator-launch",
            "scopes": sorted(DEFAULT_UI_SCOPES),
            "credential_type": "env_launch_token",
        }
    # 3. Ephemeral fallback only when no env/file operator token is configured.
    if not env_launch and load_operator_token_file() is None:
        if hmac.compare_digest(raw_token, _EPHEMERAL_LAUNCH_TOKEN):
            return {
                "sub": "operator-launch",
                "scopes": sorted(DEFAULT_UI_SCOPES),
                "credential_type": "ephemeral_launch_token",
            }
    return None


def verify_launch_token(raw_token: str) -> bool:
    ctx = authorize_session_bootstrap(raw_token)
    return ctx is not None and {"execute", "reset"}.issubset(set(ctx["scopes"]))


def revoke_session(sid: str | None, exp: float | None = None) -> None:
    if not sid:
        return
    now = time.time()
    ttl_exp = float(exp) if exp is not None and float(exp) > now else (now + DEFAULT_TTL_SECONDS * 24)
    with _REVOKED_LOCK:
        _prune_mem_revocations(now)
        _REVOKED_SESSIONS[sid] = max(_REVOKED_SESSIONS.get(sid, 0.0), ttl_exp)
    _mutate_revocations("sid", sid, exp=ttl_exp)


def issue_session(
    scopes: Iterable[str],
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    sub: str = "browser-session",
    host: str = "",
    parent_jti: str | None = None,
    tenant: str | None = None,
) -> tuple[str, dict]:
    """Issue a signed session cookie value bound to a random session ID, trusted host, tenant, and explicit scopes."""
    valid_scopes = validate_scopes(scopes)
    _validate_subject(sub)
    ttl_seconds = _validate_ttl(ttl_seconds)
    if tenant is not None and (not isinstance(tenant, str) or len(tenant) > 256
                                or tenant.strip().lower() == "default"):
        raise ValueError("invalid session tenant")
    if parent_jti is not None and (not isinstance(parent_jti, str) or len(parent_jti) > 256):
        raise ValueError("invalid parent_jti")
    now_f = time.time()
    now = int(now_f)
    payload = {
        "typ": "session",
        "sid": secrets.token_urlsafe(24),
        "sub": sub,
        "host": host.lower(),
        "scopes": valid_scopes,
        "iat": round(now_f, 6),
        "exp": now + int(ttl_seconds),
    }
    if tenant:
        payload["tenant"] = str(tenant)
    if parent_jti:
        payload["parent_jti"] = str(parent_jti)
    return _sign_payload(payload), payload


def verify_session(cookie_val: str | None, expected_host: str | None = None) -> dict | None:
    if not isinstance(cookie_val, str) or not cookie_val or len(cookie_val) > MAX_TOKEN_CHARS:
        return None
    payload = _verify_signed_blob(cookie_val)
    if (
        payload
        and payload.get("typ") == "session"
        and isinstance(payload.get("sid"), str)
        and 16 <= len(payload["sid"]) <= 256
        and isinstance(payload.get("iat"), (int, float))
    ):
        if _is_revoked("sid", payload["sid"], iat=payload.get("iat")):
            return None
        if payload.get("parent_jti") and _is_revoked("jti", payload.get("parent_jti"), iat=payload.get("iat")):
            return None
        if expected_host is not None:
            if not payload.get("host") or payload.get("host") != expected_host.lower():
                return None
        try:
            payload["scopes"] = validate_scopes(payload.get("scopes"))
        except ValueError:
            return None
        payload["auth_type"] = "session"
        return payload
    return None


def issue_csrf_token(sid: str, ttl_seconds: int = CSRF_TTL_SECONDS) -> str:
    """Create a session-bound HMAC CSRF token."""
    ttl_seconds = _validate_ttl(ttl_seconds)
    exp = int(time.time()) + int(ttl_seconds)
    nonce = secrets.token_urlsafe(16)
    msg = f"{sid}:{exp}:{nonce}".encode("utf-8")
    sig = _b64e(hmac.new(_signing_key(), msg, hashlib.sha256).digest())
    return f"{exp}.{nonce}.{sig}"


def verify_csrf_token(sid: str, token: str | None) -> bool:
    """Validate that the CSRF token is well-formed, unexpired, and bound to `sid`."""
    if not sid or not isinstance(token, str) or len(token) > 512 or token.count(".") != 2:
        return False
    exp_s, nonce, sig = token.split(".", 2)
    if not exp_s.isdigit() or not nonce or not sig:
        return False
    if int(exp_s) <= int(time.time()):
        return False
    msg = f"{sid}:{exp_s}:{nonce}".encode("utf-8")
    expected = _b64e(hmac.new(_signing_key(), msg, hashlib.sha256).digest())
    return hmac.compare_digest(sig, expected)


def allowed_hosts() -> frozenset[str]:
    env_hosts = os.getenv("MIRAGE_ALLOWED_HOSTS", "")
    if not env_hosts.strip():
        return DEFAULT_ALLOWED_HOSTS
    extra = {h.strip().lower() for h in env_hosts.split(",") if h.strip() and "*" not in h}
    if deployment_profile() != "local":
        # Strict profiles: the explicit allowlist replaces localhost defaults.
        return frozenset(extra)
    return DEFAULT_ALLOWED_HOSTS | frozenset(extra)


def validate_host_headers(raw_hosts: list[str]) -> str | None:
    """Strictly validate Host header against allowlist; reject missing, duplicate, or malformed hosts."""
    if len(raw_hosts) != 1:
        return None
    host = raw_hosts[0].strip().lower()
    if not host or any(c in host for c in (" ", "\t", "@", "/", "\\", "?", "#")):
        return None
    if host not in allowed_hosts():
        return None
    return host


def _normalize_origin(raw: str) -> str | None:
    if not raw or raw.strip().lower() == "null":
        return None
    if len(raw) > 512:
        return None
    parsed = urlparse(raw.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    if parsed.path not in ("", "/"):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def allowed_origins() -> frozenset[str]:
    """Return the independent static origin allowlist (never derived from untrusted Host headers)."""
    env_origins = os.getenv("MIRAGE_ALLOWED_ORIGINS", "")
    if not env_origins.strip():
        return DEFAULT_ALLOWED_ORIGINS
    extra = set()
    for item in env_origins.split(","):
        norm = _normalize_origin(item)
        if norm:
            extra.add(norm)
    if deployment_profile() != "local":
        return frozenset(extra)
    return DEFAULT_ALLOWED_ORIGINS | frozenset(extra)


def is_trusted_request_origin(request: Request, *, require_header: bool = True) -> bool:
    """Verify Origin (or Referer when allowed) against the independent origin allowlist."""
    origin_headers = request.headers.getlist("origin") if hasattr(request.headers, "getlist") else (
        [request.headers["origin"]] if "origin" in request.headers else []
    )
    if len(origin_headers) > 1:
        return False
    allowed = allowed_origins()
    if origin_headers:
        norm = _normalize_origin(origin_headers[0])
        return norm is not None and norm in allowed
    referer_hdr = request.headers.get("referer")
    if referer_hdr is not None and not require_header:
        norm = _normalize_origin(referer_hdr)
        return norm is not None and norm in allowed
    return not require_header


def required_permission(method: str, path: str) -> str | None:
    """Return required permission scope for (method, path), or None if unmapped (deny-by-default)."""
    m = method.upper()
    for route_method, pattern, perm in ENDPOINT_PERMISSIONS:
        if route_method == m and pattern.match(path):
            return perm
    return None


def _build_approved_tool_allowlist() -> frozenset[str]:
    """Enumerate narrowly scoped approved tool paths at startup (immutable)."""
    base = BASE_DIR.resolve()
    approved: set[str] = set()
    for group in ("tools", "malicious_tools"):
        gdir = base / group
        if not gdir.is_dir() or gdir.is_symlink():
            continue
        for child in gdir.iterdir():
            if child.is_symlink() or not child.is_dir():
                continue
            tool_py = child / "tool.py"
            manifest_json = child / "manifest.json"
            if tool_py.is_symlink() or manifest_json.is_symlink():
                continue
            if tool_py.is_file() and manifest_json.is_file():
                approved.add(f"{group}/{child.name}")
    probe = base / "tests" / "fixtures" / "env_probe"
    if (
        probe.is_dir()
        and not probe.is_symlink()
        and (probe / "tool.py").is_file()
        and (probe / "manifest.json").is_file()
    ):
        approved.add("tests/fixtures/env_probe")
    return frozenset(approved)


APPROVED_TOOLS: frozenset[str] = _build_approved_tool_allowlist()


def resolve_approved_tool(tool_dir: str, *, allow_test_fixtures: bool = True) -> Path:
    """Strictly validate `tool_dir` against the immutable allowlist and reject traversal/symlinks."""
    if not isinstance(tool_dir, str) or not tool_dir or "\x00" in tool_dir or "\\" in tool_dir or tool_dir.startswith("/"):
        raise HTTPException(400, "invalid tool_dir")
    raw = Path(tool_dir)
    if raw.is_absolute() or ".." in raw.parts or "." in raw.parts:
        raise HTTPException(400, "invalid tool_dir")
    norm = raw.as_posix()
    if norm not in APPROVED_TOOLS:
        raise HTTPException(403, "tool_dir is not in the approved allowlist")
    if not allow_test_fixtures and not (norm.startswith("tools/") or norm.startswith("malicious_tools/")):
        raise HTTPException(403, "tool_dir is not in the approved allowlist")

    base = BASE_DIR.resolve()
    cur = base
    for part in raw.parts:
        cur = cur / part
        if cur.is_symlink():
            raise HTTPException(400, "invalid tool_dir")
    folder = cur.resolve()
    if not folder.is_relative_to(base):
        raise HTTPException(400, "invalid tool_dir")
    tool_py = folder / "tool.py"
    manifest_json = folder / "manifest.json"
    if (
        tool_py.is_symlink()
        or manifest_json.is_symlink()
        or not tool_py.is_file()
        or not manifest_json.is_file()
    ):
        raise HTTPException(400, "tool_dir not found")
    return folder


def _cli() -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(prog="python -m api.security", description="MIRAGE operator credential provisioning")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prov = sub.add_parser("provision", help="Provision a scoped operator token")
    p_prov.add_argument("--scopes", default="read,execute,audit,reset", help="Comma-separated scopes")
    p_prov.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="Lifetime in seconds")
    p_prov.add_argument("--tenant", default=None, help="Optional explicit tenant ID claim")
    p_prov.add_argument("--write-file", action="store_true", help="Write token to user-private operator_token.json (0600, outside data/)")
    p_prov.add_argument("--show", action="store_true", help="Print the token to stdout for local copy/paste")

    p_rot = sub.add_parser("rotate", help="Revoke and replace user-private operator_token.json")
    p_rot.add_argument("--scopes", default="read,execute,audit,reset", help="Comma-separated scopes")
    p_rot.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="Lifetime in seconds")
    p_rot.add_argument("--tenant", default=None, help="Optional explicit tenant ID claim")
    p_rot.add_argument("--show", action="store_true", help="Print the new token to stdout")

    sub.add_parser("revoke", help="Revoke and delete operator token")
    sub.add_parser("status", help="Show safe auth configuration metadata (no secrets)")
    sub.add_parser("recover-revocations", help="Back up corrupt revocations.json and advance min_iat to invalidate prior tokens")

    ns = parser.parse_args()
    if getattr(ns, "ttl", 0) and ns.ttl > MAX_TTL_SECONDS:
        parser.error(f"--ttl must not exceed {MAX_TTL_SECONDS} seconds (24h)")
    if ns.cmd == "status":
        print(json.dumps(startup_auth_status(), indent=2))
        return 0
    if ns.cmd == "recover-revocations":
        res = recover_revocations_store(backup=True)
        print(json.dumps(res, indent=2))
        return 0
    if ns.cmd == "revoke":
        removed = revoke_operator_token()
        print("Operator token revoked." if removed else "No file-backed operator token found.")
        return 0
    scopes = [s.strip() for s in ns.scopes.split(",") if s.strip()]
    if ns.cmd == "provision":
        if ns.write_file:
            res = provision_operator_token(scopes=scopes, ttl_seconds=ns.ttl, tenant=ns.tenant)
            print(f"Provisioned file={res['path']} scopes={','.join(res['scopes'])} exp={res['exp']} jti={res['jti']}")
            if ns.show or sys.stdout.isatty():
                print(f"Operator token (keep secret, paste in UI): {res['token']}")
        else:
            tok = issue_token("operator", scopes, ttl_seconds=ns.ttl, tenant=ns.tenant)
            print(f"Provisioned ephemeral token scopes={','.join(validate_scopes(scopes))} ttl={ns.ttl}s")
            if ns.show or sys.stdout.isatty():
                print(f"Operator token (keep secret, paste in UI): {tok}")
        return 0
    if ns.cmd == "rotate":
        res = rotate_operator_token(scopes=scopes, ttl_seconds=ns.ttl, tenant=ns.tenant)
        print(f"Rotated file={res['path']} scopes={','.join(res['scopes'])} exp={res['exp']} jti={res['jti']}")
        if ns.show or sys.stdout.isatty():
            print(f"Operator token (keep secret, paste in UI): {res['token']}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
