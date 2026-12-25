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

DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset({
    "127.0.0.1:8000",
    "localhost:8000",
    "[::1]:8000",
    "127.0.0.1",
    "localhost",
    "[::1]",
})
DEFAULT_ALLOWED_ORIGINS: frozenset[str] = frozenset({
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://[::1]:8000",
    "http://127.0.0.1",
    "http://localhost",
    "http://[::1]",
})

_REVOKED_LOCK = threading.RLock()
_REVOKED_SESSIONS: set[str] = set()
_REVOKED_TOKENS: set[str] = set()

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


def _signing_key() -> bytes:
    env_secret = os.getenv("MIRAGE_SESSION_SECRET", "")
    if env_secret:
        return hashlib.sha256(env_secret.encode("utf-8")).digest()
    return _EPHEMERAL_SECRET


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
    if not token or token.count(".") != 1:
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
    if not isinstance(exp, (int, float)) or exp <= time.time():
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


def revoke_token(jti: str | None) -> None:
    if not jti:
        return
    with _REVOKED_LOCK:
        _REVOKED_TOKENS.add(jti)


def issue_token(sub: str, scopes: Iterable[str], ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
    """Issue a signed, expiring scoped bearer token."""
    valid_scopes = validate_scopes(scopes)
    now = int(time.time())
    payload = {
        "typ": "bearer",
        "jti": secrets.token_urlsafe(16),
        "sub": sub,
        "scopes": valid_scopes,
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    return f"mirage_tok.{_sign_payload(payload)}"


def verify_bearer_token(raw_token: str) -> dict | None:
    """Verify either MIRAGE_API_TOKEN (if configured) or a signed mirage_tok."""
    if not isinstance(raw_token, str) or not raw_token:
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
            if isinstance(jti, str) and jti:
                with _REVOKED_LOCK:
                    if jti in _REVOKED_TOKENS:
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
    if token_file is not None:
        return Path(token_file)
    env_p = os.getenv("MIRAGE_OPERATOR_TOKEN_FILE", "")
    if env_p:
        return Path(env_p)
    return BASE_DIR / "data" / ".operator_token"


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
) -> dict:
    """Provision a scoped, expiring operator token into a 0600 file (race-safe)."""
    valid_scopes = validate_scopes(scopes)
    path = _operator_token_path(token_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tok = issue_token("operator", valid_scopes, ttl_seconds=ttl_seconds)
    info = verify_bearer_token(tok)
    record = {
        "token": tok,
        "sub": "operator",
        "scopes": valid_scopes,
        "jti": info["jti"],
        "exp": info["exp"],
    }
    raw = json.dumps(record, indent=2) + "\n"

    with _REVOKED_LOCK:
        if not overwrite:
            try:
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                existing = load_operator_token_file(path)
                if existing is not None:
                    return {**existing, "created": False}
                # Existing file is invalid/expired/corrupt: replace atomically.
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

        # Atomic replacement (rotation or replacing invalid file)
        if path.exists() and not path.is_symlink():
            old = load_operator_token_file(path)
            if old and old.get("jti"):
                _REVOKED_TOKENS.add(old["jti"])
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


def rotate_operator_token(
    scopes: Iterable[str] = DEFAULT_UI_SCOPES,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    token_file: Path | str | None = None,
) -> dict:
    """Revoke any existing file-backed operator token and atomically issue a new one."""
    return provision_operator_token(scopes=scopes, ttl_seconds=ttl_seconds, token_file=token_file, overwrite=True)


def revoke_operator_token(token_file: Path | str | None = None) -> bool:
    """Revoke and delete the file-backed operator token if present."""
    path = _operator_token_path(token_file)
    info = load_operator_token_file(path)
    if info and info.get("jti"):
        revoke_token(info["jti"])
    existed = path.exists()
    path.unlink(missing_ok=True)
    return existed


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
    """Validate an authorization token and return the exact non-escalating (sub, scopes) context.

    - Operator launch token (`get_launch_token()`) grants `DEFAULT_UI_SCOPES`.
    - Any API/bearer token preserves ONLY its own validated scopes (read-only stays read-only).
    """
    if not isinstance(raw_token, str) or not raw_token:
        return None
    expected = get_launch_token()
    if hmac.compare_digest(raw_token, expected):
        return {"sub": "operator-launch", "scopes": sorted(DEFAULT_UI_SCOPES)}
    principal = verify_bearer_token(raw_token)
    if principal is not None:
        return {"sub": str(principal.get("sub", "api-token")), "scopes": list(principal["scopes"])}
    return None


def verify_launch_token(raw_token: str) -> bool:
    ctx = authorize_session_bootstrap(raw_token)
    return ctx is not None and {"execute", "reset"}.issubset(set(ctx["scopes"]))


def revoke_session(sid: str | None) -> None:
    if not sid:
        return
    with _REVOKED_LOCK:
        _REVOKED_SESSIONS.add(sid)


def issue_session(
    scopes: Iterable[str],
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    sub: str = "browser-session",
    host: str = "",
) -> tuple[str, dict]:
    """Issue a signed session cookie value bound to a random session ID, trusted host, and explicit scopes."""
    valid_scopes = validate_scopes(scopes)
    now = int(time.time())
    payload = {
        "typ": "session",
        "sid": secrets.token_urlsafe(24),
        "sub": sub,
        "host": host.lower(),
        "scopes": valid_scopes,
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    return _sign_payload(payload), payload


def verify_session(cookie_val: str | None, expected_host: str | None = None) -> dict | None:
    if not isinstance(cookie_val, str) or not cookie_val:
        return None
    payload = _verify_signed_blob(cookie_val)
    if (
        payload
        and payload.get("typ") == "session"
        and isinstance(payload.get("sid"), str)
        and len(payload["sid"]) >= 16
    ):
        with _REVOKED_LOCK:
            if payload["sid"] in _REVOKED_SESSIONS:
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
    exp = int(time.time()) + int(ttl_seconds)
    nonce = secrets.token_urlsafe(16)
    msg = f"{sid}:{exp}:{nonce}".encode("utf-8")
    sig = _b64e(hmac.new(_signing_key(), msg, hashlib.sha256).digest())
    return f"{exp}.{nonce}.{sig}"


def verify_csrf_token(sid: str, token: str | None) -> bool:
    """Validate that the CSRF token is well-formed, unexpired, and bound to `sid`."""
    if not sid or not token or token.count(".") != 2:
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
    extra = {h.strip().lower() for h in env_hosts.split(",") if h.strip()}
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
    parsed = urlparse(raw.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    if parsed.username or parsed.password:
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
    p_prov.add_argument("--write-file", action="store_true", help="Write token to data/.operator_token (0600)")
    p_prov.add_argument("--show", action="store_true", help="Print the token to stdout for local copy/paste")

    p_rot = sub.add_parser("rotate", help="Revoke and replace data/.operator_token")
    p_rot.add_argument("--scopes", default="read,execute,audit,reset", help="Comma-separated scopes")
    p_rot.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="Lifetime in seconds")
    p_rot.add_argument("--show", action="store_true", help="Print the new token to stdout")

    sub.add_parser("revoke", help="Revoke and delete data/.operator_token")
    sub.add_parser("status", help="Show safe auth configuration metadata (no secrets)")

    ns = parser.parse_args()
    if ns.cmd == "status":
        print(json.dumps(startup_auth_status(), indent=2))
        return 0
    if ns.cmd == "revoke":
        removed = revoke_operator_token()
        print("Operator token revoked." if removed else "No file-backed operator token found.")
        return 0
    scopes = [s.strip() for s in ns.scopes.split(",") if s.strip()]
    if ns.cmd == "provision":
        if ns.write_file:
            res = provision_operator_token(scopes=scopes, ttl_seconds=ns.ttl)
            print(f"Provisioned file={res['path']} scopes={','.join(res['scopes'])} exp={res['exp']} jti={res['jti']}")
            if ns.show or sys.stdout.isatty():
                print(f"Operator token (keep secret, paste in UI): {res['token']}")
        else:
            tok = issue_token("operator", scopes, ttl_seconds=ns.ttl)
            print(f"Provisioned ephemeral token scopes={','.join(validate_scopes(scopes))} ttl={ns.ttl}s")
            if ns.show or sys.stdout.isatty():
                print(f"Operator token (keep secret, paste in UI): {tok}")
        return 0
    if ns.cmd == "rotate":
        res = rotate_operator_token(scopes=scopes, ttl_seconds=ns.ttl)
        print(f"Rotated file={res['path']} scopes={','.join(res['scopes'])} exp={res['exp']} jti={res['jti']}")
        if ns.show or sys.stdout.isatty():
            print(f"Operator token (keep secret, paste in UI): {res['token']}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
