"""MIRAGE backend: submit a tool, run it, fetch the results."""
import hashlib
import ipaddress
import json
import re
import os
import secrets
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from typing import Literal
from fastapi import FastAPI, HTTPException, Path as FPath, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from config import BASE_DIR
from api import security as api_security
from core import access_audit, analyzer, claims, counter as counter_mod, db, hunter, policy, redact
from core.runner import run_tool
from mirage.sandbox import DockerUnavailableError


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _preflight = api_security.validate_deployment_config()
    for _warning in _preflight.get("warnings", []):
        api_security.log_security_event("preflight_warning", str(_warning))
    try:
        db.migrate_plaintext_records()
    except Exception as exc:
        api_security.log_security_event("db_migration_failed", f"err={type(exc).__name__}")
        raise
    st = api_security.startup_auth_status()
    if st["configured"]:
        api_security.log_security_event("startup_auth_ready", f"mode={st['mode']} scopes={','.join(st['scopes'])}")
    else:
        api_security.log_security_event("startup_auth_unconfigured", f"mode={st['mode']}")
    yield
    with _rate_lock:
        _rate_buckets.clear()
    with _state_lock:
        _execution_records.clear()


# Interactive docs/OpenAPI are disabled outright (not merely unmapped), so a
# future permission-map change cannot accidentally expose them.
app = FastAPI(
    title="MIRAGE", lifespan=lifespan,
    docs_url=None, redoc_url=None, openapi_url=None,
)


@app.exception_handler(db.DatabaseCryptoError)
async def _db_crypto_error_handler(_request: Request, _exc: db.DatabaseCryptoError):
    return JSONResponse(status_code=500, content={"detail": "Database integrity or decryption failure"})


@app.exception_handler(api_security.SecurityStateError)
async def _security_state_error_handler(_request: Request, _exc: api_security.SecurityStateError):
    return JSONResponse(status_code=503, content={"detail": "Security state unavailable or corrupted; operator recovery required"})

MAX_REQUEST_BYTES = 64 * 1024
MAX_ARGS_BYTES = 32 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
RATE_LIMIT_WINDOW_SEC = 60

_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = {}


def _env_int(name: str, default: int, *, lo: int = 1, hi: int = 10000) -> int:
    """Read a bounded positive int env var; invalid values fall back to default.

    A malformed or zero/negative/huge rate-limit setting must neither crash
    requests (500) nor silently disable rate limiting.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if lo <= value <= hi else default


def _rate_limit(name: str, default: int) -> int:
    return _env_int(name, default, lo=1, hi=100000)


class _PayloadTooLarge(Exception):
    pass


class RequestSizeLimitMiddleware:
    """ASGI middleware enforcing request body limits for both Content-Length and chunked streams."""

    def __init__(self, app, max_bytes: int = MAX_REQUEST_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_hosts = [
            v.decode("latin-1")
            for k, v in scope.get("headers", [])
            if k.lower() == b"host"
        ]
        if api_security.validate_host_headers(raw_hosts) is None:
            api_security.log_security_event("untrusted_host", f"path={scope.get('path', '')}")
            resp = JSONResponse(status_code=403, content={"detail": "Untrusted Host header"})
            await resp(scope, receive, send)
            return

        cl_values = [
            v.decode("latin-1").strip()
            for k, v in scope.get("headers", [])
            if k.lower() == b"content-length"
        ]
        if cl_values:
            if len(set(cl_values)) > 1:
                resp = JSONResponse(status_code=400, content={"detail": "Conflicting Content-Length headers"})
                await resp(scope, receive, send)
                return
            try:
                declared = int(cl_values[0])
            except ValueError:
                resp = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
                await resp(scope, receive, send)
                return
            if declared < 0:
                resp = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
                await resp(scope, receive, send)
                return
            if declared > self.max_bytes:
                resp = JSONResponse(status_code=413, content={"detail": "Request payload too large"})
                await resp(scope, receive, send)
                return

        total = 0
        exceeded = False
        response_started = False

        req_path = scope.get("path", "")
        trust_hdrs_raw = (
            (b"x-mirage-trust-class", _ADVISORY_TRUST_BOUNDARY["evidence_trust_class"].encode("ascii")),
            (b"x-mirage-events-unforgeable", b"false"),
            (b"x-mirage-tamper-resistant", b"false"),
            (b"x-mirage-hostile-code-contained", b"false"),
        ) if req_path.startswith(("/runs", "/api/monitor", "/api/hunt", "/api/audit")) else ()

        def _inject_trust_headers(headers_list):
            if not trust_hdrs_raw:
                return headers_list
            out = list(headers_list)
            existing = {k.lower() for k, _ in out}
            for hk, hv in trust_hdrs_raw:
                if hk not in existing:
                    out.append((hk, hv))
            return out

        async def _send_413():
            nonlocal response_started
            if response_started:
                return
            response_started = True
            resp = JSONResponse(status_code=413, content={"detail": "Request payload too large"})
            if trust_hdrs_raw:
                for hk, hv in trust_hdrs_raw:
                    resp.headers.setdefault(hk.decode("ascii"), hv.decode("ascii"))
            await resp(scope, receive, send)

        async def tracked_send(message):
            nonlocal response_started
            if exceeded:
                if message["type"] == "http.response.start":
                    await _send_413()
                return
            if message["type"] == "http.response.start":
                response_started = True
                if trust_hdrs_raw:
                    message = {**message, "headers": _inject_trust_headers(message.get("headers", []))}
            await send(message)

        async def limited_receive():
            nonlocal total, exceeded
            msg = await receive()
            if msg["type"] == "http.request":
                body = msg.get("body", b"")
                total += len(body)
                if total > self.max_bytes:
                    exceeded = True
                    raise _PayloadTooLarge()
            return msg

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _PayloadTooLarge:
            await _send_413()


app.add_middleware(RequestSizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)


def _trusted_proxy_networks() -> tuple:
    raw = os.getenv("MIRAGE_TRUSTED_PROXIES", "").strip()
    if not raw:
        return ()
    nets = []
    for part in raw.split(","):
        tok = part.strip()
        if not tok:
            return ()  # malformed config: trust no proxy (fail closed)
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            return ()
        if net.prefixlen == 0:
            return ()  # never trust X-Forwarded-For from every peer
        nets.append(net)
    return tuple(nets)


def _client_ip(request: Request) -> str:
    """Extract client IP safely; only honor X-Forwarded-For from explicit MIRAGE_TRUSTED_PROXIES."""
    peer = request.client.host if request.client and request.client.host else "unknown"
    trusted = _trusted_proxy_networks()
    if not trusted or peer == "unknown":
        return peer
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_ip in net for net in trusted):
        # Untrusted peer: ignore attacker-controlled X-Forwarded-For completely.
        return str(peer_ip)
    raw_headers = request.headers.getlist("x-forwarded-for") if hasattr(request.headers, "getlist") else (
        [request.headers["x-forwarded-for"]] if "x-forwarded-for" in request.headers else []
    )
    if len(raw_headers) != 1:
        # Missing or ambiguous duplicate X-Forwarded-For headers: fall back to direct peer.
        return str(peer_ip)
    parts = [p.strip() for p in raw_headers[0].split(",")]
    if not parts or any(not p for p in parts):
        return str(peer_ip)
    parsed_ips = []
    for p in parts:
        try:
            parsed_ips.append(ipaddress.ip_address(p))
        except ValueError:
            # Malformed hop in XFF: reject the header and fall back to direct peer.
            return str(peer_ip)
    # Walk right-to-left skipping trusted proxy hops; return the first untrusted client IP.
    for ip_obj in reversed(parsed_ips):
        if not any(ip_obj in net for net in trusted):
            return str(ip_obj)
    return str(parsed_ips[0])


def _peek_auth_fail_limit(request: Request, limit: int) -> None:
    """Reject already-locked-out clients BEFORE expensive token/session verification."""
    client = _client_ip(request)
    key = f"auth_fail:{client}"
    max_buckets = _env_int("MIRAGE_MAX_RATE_BUCKETS", 2048, lo=16, hi=100000)
    now = time.monotonic()
    with _rate_lock:
        if key not in _rate_buckets and len(_rate_buckets) >= max_buckets:
            key = "auth_fail:__overflow__"
        q = _rate_buckets.get(key)
        if not q:
            return
        while q and now - q[0] >= RATE_LIMIT_WINDOW_SEC:
            q.popleft()
        if len(q) >= limit:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SEC - (now - q[0])))
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )


def _principal_rate_key(request: Request) -> str:
    """Stable per-principal rate-limit identity (tenant, else subject), hashed."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if isinstance(principal, dict):
        ident = principal.get("tenant") or principal.get("sub")
        if isinstance(ident, str) and ident:
            return hashlib.sha256(ident.encode("utf-8")).hexdigest()[:16]
    return "anon"


def _check_rate_limit(request: Request, bucket: str, limit: int) -> None:
    """Enforce fixed-window rate limits (Redis-backed when MIRAGE_REDIS_URL is set, bounded in-memory fallback).

    Buckets are keyed by client IP *and* principal, so one tenant/principal
    behind a shared NAT/proxy cannot exhaust another's quota.
    """
    limit = max(1, min(int(limit), 100000))
    client = _client_ip(request)
    # auth_fail is keyed by IP only: the principal is unknown on failure and
    # _peek_auth_fail_limit must see the same bucket before verification.
    key = f"{bucket}:{client}" if bucket == "auth_fail" else f"{bucket}:{client}:{_principal_rate_key(request)}"
    if os.getenv("MIRAGE_REDIS_URL", "").strip():
        from api import rate_limit as rl_mod
        redis_res = rl_mod.check_redis_limit(key, limit, RATE_LIMIT_WINDOW_SEC)
        if redis_res is not None:
            allowed, retry_after = redis_res
            if not allowed:
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            return
        if api_security.deployment_profile() in ("multi-tenant", "external"):
            raise HTTPException(
                status_code=503,
                detail="Distributed rate limiter unavailable; failing closed.",
            )
    max_buckets = _env_int("MIRAGE_MAX_RATE_BUCKETS", 2048, lo=16, hi=100000)
    now = time.monotonic()
    with _rate_lock:
        if key not in _rate_buckets:
            if len(_rate_buckets) >= max_buckets:
                stale = [
                    k for k, dq in _rate_buckets.items()
                    if not dq or now - dq[-1] >= RATE_LIMIT_WINDOW_SEC
                ]
                for k in stale:
                    del _rate_buckets[k]
            if len(_rate_buckets) >= max_buckets:
                # Never bypass rate limiting or allocate unbounded keys when at capacity.
                key = f"{bucket}:__overflow__"
            if key not in _rate_buckets:
                _rate_buckets[key] = deque()
        q = _rate_buckets[key]
        while q and now - q[0] >= RATE_LIMIT_WINDOW_SEC:
            q.popleft()
        if len(q) >= limit:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SEC - (now - q[0])))
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        q.append(now)


_CSP_BASE = (
    "default-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'; connect-src 'self'; "
    "img-src 'self' data:; font-src 'self'; worker-src 'none'; manifest-src 'self'"
)
_preview_csp_cache: tuple[int, int, str] | None = None


def _preview_csp() -> str:
    """CSP for the single-file UI, hashing its inline script/style blocks.

    Hashes are computed from the file actually served, so no
    'unsafe-inline' script allowance is needed. Style *attributes* in the
    markup still require style-src-attr 'unsafe-inline'.
    """
    global _preview_csp_cache
    preview = BASE_DIR / "frontend" / "preview.html"
    try:
        st = preview.stat()
        cache_key = (st.st_mtime_ns, st.st_size)
        if _preview_csp_cache is not None and _preview_csp_cache[:2] == cache_key:
            return _preview_csp_cache[2]
        html = preview.read_bytes()
    except OSError:
        return _CSP_BASE + "; script-src 'none'; style-src 'self'"
    import base64 as _b64
    def _hashes(tag: bytes) -> list[str]:
        out = []
        for m in re.finditer(rb"<" + tag + rb"(?:\s[^>]*)?>(.*?)</" + tag + rb">", html, re.S | re.I):
            digest = _b64.b64encode(hashlib.sha256(m.group(1)).digest()).decode("ascii")
            out.append(f"'sha256-{digest}'")
        return out
    script_hashes = _hashes(b"script")
    style_hashes = _hashes(b"style")
    script_src = " ".join(["'self'", *script_hashes]) if script_hashes else "'none'"
    style_src = " ".join(["'self'", *style_hashes])
    csp = (
        f"{_CSP_BASE}; script-src {script_src}; style-src {style_src}; "
        "style-src-attr 'unsafe-inline'"
    )
    _preview_csp_cache = (cache_key[0], cache_key[1], csp)
    return csp


def _csp_for_path(path: str) -> str:
    if path == "/":
        return _preview_csp()
    return _CSP_BASE + "; script-src 'none'; style-src 'self'"


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > MAX_REQUEST_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Request payload too large"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})

    method = request.method.upper()
    path = request.url.path
    raw_hosts = request.headers.getlist("host") if hasattr(request.headers, "getlist") else (
        [request.headers["host"]] if "host" in request.headers else []
    )
    valid_host = api_security.validate_host_headers(raw_hosts)
    if valid_host is None:
        api_security.log_security_event("untrusted_host", f"method={method} path={path}")
        return JSONResponse(status_code=403, content={"detail": "Untrusted Host header"})

    is_public = (
        (method == "GET" and (path in api_security.PUBLIC_GET_PATHS or path.startswith("/assets/")))
        or (method == "POST" and path == "/api/auth/session")
    )

    principal = None
    if not is_public:
        auth_fail_limit = _rate_limit("MIRAGE_RATE_LIMIT_AUTH_FAIL", 20)
        auth_hdr = request.headers.get("authorization")
        cookie_val = request.cookies.get(api_security.SESSION_COOKIE_NAME) if auth_hdr is None else None
        if auth_hdr is not None or cookie_val:
            try:
                _peek_auth_fail_limit(request, auth_fail_limit)
            except HTTPException as exc:
                return JSONResponse(status_code=429, content={"detail": exc.detail}, headers=exc.headers)
        if auth_hdr is not None:
            scheme, _, raw_token = auth_hdr.partition(" ")
            if scheme.lower() != "bearer" or not raw_token:
                api_security.log_security_event("invalid_bearer_format", f"path={path}")
                try:
                    _check_rate_limit(request, "auth_fail", auth_fail_limit)
                except HTTPException as exc:
                    return JSONResponse(status_code=429, content={"detail": exc.detail}, headers=exc.headers)
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Unauthorized"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
            principal = api_security.verify_bearer_token(raw_token)
            if principal is None:
                api_security.log_security_event("invalid_bearer_token", f"path={path}")
                try:
                    _check_rate_limit(request, "auth_fail", auth_fail_limit)
                except HTTPException as exc:
                    return JSONResponse(status_code=429, content={"detail": exc.detail}, headers=exc.headers)
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid or expired token"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
        else:
            principal = api_security.verify_session(cookie_val, expected_host=valid_host)
            if principal is None:
                api_security.log_security_event("unauthenticated_request", f"method={method} path={path}")
                if cookie_val:
                    try:
                        _check_rate_limit(request, "auth_fail", auth_fail_limit)
                    except HTTPException as exc:
                        return JSONResponse(status_code=429, content={"detail": exc.detail}, headers=exc.headers)
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Authentication required"},
                    headers={"WWW-Authenticate": "Bearer"},
                )

        if method in api_security.STATE_CHANGING_METHODS:
            req_origin_needed = principal.get("auth_type") == "session"
            if not api_security.is_trusted_request_origin(request, require_header=req_origin_needed):
                api_security.log_security_event("untrusted_origin", f"method={method} path={path}")
                return JSONResponse(status_code=403, content={"detail": "Cross-origin or missing Origin rejected"})
            if principal.get("auth_type") == "session":
                csrf_tok = request.headers.get(api_security.CSRF_HEADER_NAME)
                if not api_security.verify_csrf_token(principal.get("sid", ""), csrf_tok):
                    api_security.log_security_event("invalid_csrf", f"path={path}")
                    return JSONResponse(status_code=403, content={"detail": "Invalid or missing CSRF token"})

        perm = api_security.required_permission(method, path)
        if perm is None:
            api_security.log_security_event("unmapped_route_denied", f"method={method} path={path}")
            return JSONResponse(status_code=403, content={"detail": "Operation not permitted"})
        if perm == "csrf":
            if principal.get("auth_type") != "session":
                return JSONResponse(status_code=403, content={"detail": "Browser session required"})
        elif perm not in principal.get("scopes", ()):
            api_security.log_security_event("insufficient_scope", f"perm={perm} path={path}")
            return JSONResponse(status_code=403, content={"detail": "Insufficient permissions"})
        request.state.principal = principal
    request.state.valid_host = valid_host

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers.setdefault("Content-Security-Policy", _csp_for_path(path))
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    )
    if request.url.scheme == "https" or api_security.deployment_profile() != "local":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    if path.startswith(("/runs", "/api/monitor", "/api/hunt", "/api/audit")):
        response.headers.setdefault("X-MIRAGE-Trust-Class", _ADVISORY_TRUST_BOUNDARY["evidence_trust_class"])
        response.headers.setdefault("X-MIRAGE-Events-Unforgeable", "false")
        response.headers.setdefault("X-MIRAGE-Tamper-Resistant", "false")
        response.headers.setdefault("X-MIRAGE-Hostile-Code-Contained", "false")
    return response


@app.exception_handler(Exception)
async def safe_exception_handler(_request: Request, _exc: Exception):
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


def _check_json_depth(obj, depth: int = 0, max_depth: int = 16) -> None:
    if depth > max_depth:
        raise ValueError("JSON nesting depth exceeds limit")
    if isinstance(obj, dict):
        if len(obj) > 200:
            raise ValueError("JSON object too many keys")
        for k, v in obj.items():
            if not isinstance(k, str) or len(k) > 256:
                raise ValueError("JSON object key too long")
            _check_json_depth(v, depth + 1, max_depth)
    elif isinstance(obj, list):
        if len(obj) > 500:
            raise ValueError("JSON array too large")
        for v in obj:
            _check_json_depth(v, depth + 1, max_depth)
    elif isinstance(obj, str):
        if len(obj) > 65536:
            raise ValueError("JSON string value too long")


class ToolIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=256)


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_id: int = Field(ge=1, le=10_000_000)
    args: dict = Field(default_factory=dict)

    @field_validator("args")
    @classmethod
    def _val_args(cls, v: dict) -> dict:
        _check_json_depth(v)
        return v


class MonitorIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_dir: str = Field(min_length=1, max_length=256)
    args: dict = Field(default_factory=dict)
    block: bool = False
    # When blocking, repeat the most recent unblocked run of this tool
    # (restore the run counter to what it was before that run), so the
    # before/after pair shows the same attempt with and without policy.
    repeat_last: bool = False
    run_id: str | None = Field(default=None, min_length=8, max_length=128,
                               pattern=r"^[A-Za-z0-9_-]+$")

    @field_validator("args")
    @classmethod
    def _val_args(cls, v: dict) -> dict:
        _check_json_depth(v)
        return v


class AuditIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_dir: str = Field(min_length=1, max_length=256)
    grants: dict = Field(default_factory=dict)
    mode: Literal["local", "docker"] = "docker"

    @field_validator("grants")
    @classmethod
    def _val_grants(cls, v: dict) -> dict:
        if set(v.keys()) - {"env", "files", "network"}:
            raise ValueError("unknown grant categories")
        _check_json_depth(v)
        env = v.get("env", {})
        if not isinstance(env, dict) or len(env) > 64:
            raise ValueError("grants.env must be an object with at most 64 entries")
        for k, val in env.items():
            if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", k):
                raise ValueError("grants.env keys must be valid environment variable names")
            if not isinstance(val, str) or len(val) > 4096:
                raise ValueError("grants.env values must be strings of at most 4096 characters")
        for cat in ("files", "network"):
            items = v.get(cat, [])
            if not isinstance(items, list) or len(items) > 128:
                raise ValueError(f"grants.{cat} must be a list with at most 128 entries")
            for item in items:
                if not isinstance(item, str) or not item or len(item) > 512 or "\x00" in item:
                    raise ValueError(f"grants.{cat} entries must be non-empty strings of at most 512 characters")
        return v


def found(item):
    if item is None:
        raise HTTPException(404, "not found")
    return item


def _safe_frontend_file(*parts: str) -> Path | None:
    """Return a frontend file only if no path component is a symlink and the
    resolved file stays inside frontend/ (a planted symlink must not turn
    the public UI route into an arbitrary-file read)."""
    frontend = BASE_DIR / "frontend"
    if frontend.is_symlink():
        return None
    cur = frontend
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return None
    try:
        resolved = cur.resolve()
        if not resolved.is_relative_to(frontend.resolve()):
            return None
        if not resolved.is_file() or resolved.stat().st_size > 4 * 1024 * 1024:
            return None
    except OSError:
        return None
    return resolved


@app.get("/")
def ui_index():
    for parts in (("preview.html",), ("dist", "index.html"), ("index.html",)):
        found_file = _safe_frontend_file(*parts)
        if found_file is not None:
            return FileResponse(found_file, media_type="text/html")
    raise HTTPException(404, "frontend/index.html not found")


def _assets_dir_is_safe(assets: Path) -> bool:
    """StaticFiles follows symlinks; only mount when nothing inside escapes."""
    if assets.is_symlink() or not assets.is_dir():
        return False
    try:
        root = assets.resolve()
        count = 0
        for entry in assets.rglob("*"):
            count += 1
            if count > 10000 or entry.is_symlink():
                return False
            if not entry.resolve().is_relative_to(root):
                return False
    except OSError:
        return False
    return True


_dist_assets = BASE_DIR / "frontend" / "dist" / "assets"
if _assets_dir_is_safe(_dist_assets):
    app.mount("/assets", StaticFiles(directory=str(_dist_assets.resolve())), name="assets")


def _read_manifest(folder: Path) -> dict:
    manifest_file = folder / "manifest.json"
    if manifest_file.is_symlink():
        raise HTTPException(400, "invalid manifest.json")
    try:
        with manifest_file.open("rb") as fh:
            raw = fh.read(MAX_MANIFEST_BYTES + 1)
    except OSError as exc:
        raise HTTPException(400, "invalid manifest.json") from exc
    if len(raw) > MAX_MANIFEST_BYTES:
        raise HTTPException(413, "manifest.json too large")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "invalid manifest.json") from exc
    if not isinstance(manifest, dict):
        raise HTTPException(400, "invalid manifest.json")
    return manifest


def _validated_tool_folder(tool_dir: str) -> Path:
    return api_security.resolve_approved_tool(tool_dir, allow_test_fixtures=True)


class AuthSessionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=1, max_length=8192)


@app.post("/api/auth/session")
def api_auth_session(body: AuthSessionIn, request: Request):
    """Explicitly exchange an authorization token for a host-bound browser session without elevating scopes."""
    _check_rate_limit(request, "auth", _rate_limit("MIRAGE_RATE_LIMIT_AUTH", 20))
    if not api_security.is_trusted_request_origin(request, require_header=True):
        api_security.log_security_event("auth_untrusted_origin", "path=/api/auth/session")
        raise HTTPException(403, "Cross-origin or missing Origin rejected")
    auth_ctx = api_security.authorize_session_bootstrap(body.token)
    if auth_ctx is None:
        api_security.log_security_event("auth_invalid_token", "path=/api/auth/session")
        raise HTTPException(401, "Invalid authorization token")
    # Revoke any pre-existing session cookie to prevent session fixation/reuse.
    old_cookie = request.cookies.get(api_security.SESSION_COOKIE_NAME)
    old_payload = api_security.verify_session(old_cookie)
    if old_payload:
        api_security.revoke_session(old_payload.get("sid"))
    valid_host = getattr(request.state, "valid_host", "")
    cookie_val, payload = api_security.issue_session(
        scopes=auth_ctx["scopes"],
        sub=auth_ctx["sub"],
        host=valid_host,
        parent_jti=auth_ctx.get("parent_jti"),
        tenant=auth_ctx.get("tenant"),
    )
    csrf_tok = api_security.issue_csrf_token(payload["sid"])
    is_secure = (
        request.url.scheme == "https"
        or os.getenv("MIRAGE_COOKIE_SECURE") == "1"
        or api_security.deployment_profile() in ("multi-tenant", "external")
    )
    resp = JSONResponse(content={"authenticated": True, "scopes": payload["scopes"], "csrf_token": csrf_tok})
    resp.set_cookie(
        key=api_security.SESSION_COOKIE_NAME,
        value=cookie_val,
        httponly=True,
        samesite="strict",
        secure=is_secure,
        path="/",
        max_age=api_security.DEFAULT_TTL_SECONDS,
    )
    return resp


@app.post("/api/auth/logout")
def api_auth_logout(request: Request):
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal and principal.get("auth_type") == "session":
        api_security.revoke_session(principal.get("sid"), exp=principal.get("exp"))
    resp = JSONResponse(content={"authenticated": False})
    resp.delete_cookie(
        api_security.SESSION_COOKIE_NAME, path="/",
        httponly=True, samesite="strict",
        secure=(
            request.url.scheme == "https"
            or os.getenv("MIRAGE_COOKIE_SECURE") == "1"
            or api_security.deployment_profile() != "local"
        ),
    )
    return resp


@app.get("/api/csrf")
def api_csrf(request: Request):
    principal = getattr(getattr(request, "state", None), "principal", None)
    if not principal or principal.get("auth_type") != "session":
        raise HTTPException(403, "Browser session required")
    return {"csrf_token": api_security.issue_csrf_token(principal["sid"])}


COUNTER = BASE_DIR / "data" / "run_counter.txt"
MOCK_LOG = BASE_DIR / "data" / "mock_server.log"
_state_lock = threading.Lock()
_last_counter_before: dict[tuple[str, str], tuple[str | None, int]] = {}
_execution_records: dict[str, dict] = {}
_latest_run_by_tool: dict[tuple[str, str], str] = {}


def _execution_owner(request: Request) -> str:
    """Owner key for monitor execution records: tenant if present, else subject.

    Records/latest-run pointers are scoped by this key so one principal
    cannot block, replay, or evict another principal's run chain.
    """
    principal = getattr(getattr(request, "state", None), "principal", None)
    if isinstance(principal, dict):
        ident = principal.get("tenant") or principal.get("sub")
        if isinstance(ident, str) and ident:
            return hashlib.sha256(ident.encode("utf-8")).hexdigest()[:32]
    return "local"


def _read_counter():
    return counter_mod.read_counter(COUNTER)


def _restore_counter(value):
    counter_mod.set_counter(COUNTER, value)


@app.post("/api/reset")
def api_reset(request: Request):
    """Reset demo state: run counter, mock-server log, repeat memory.

    The counter/mock log are inherently shared local-demo state, so reset is
    local-profile only (external may opt in explicitly; multi-tenant never).
    Execution records are cleared only for the calling principal.
    """
    _check_rate_limit(request, "reset", _rate_limit("MIRAGE_RATE_LIMIT_RESET", 10))
    profile = api_security.deployment_profile()
    if profile == "multi-tenant":
        raise HTTPException(403, "Global state reset is disabled in multi-tenant deployment profile")
    if profile == "external" and os.getenv("MIRAGE_ALLOW_GLOBAL_RESET", "").strip() != "1":
        raise HTTPException(403, "Global state reset is disabled in external deployment profile")
    owner = _execution_owner(request)
    with _state_lock:
        _restore_counter(None)
        if not MOCK_LOG.is_symlink():
            MOCK_LOG.unlink(missing_ok=True)
        for key in [k for k in _last_counter_before if k[0] == owner]:
            del _last_counter_before[key]
        for rid in [r for r, rec in _execution_records.items() if rec.get("owner") == owner]:
            del _execution_records[rid]
        for key in [k for k in _latest_run_by_tool if k[0] == owner]:
            del _latest_run_by_tool[key]
    return {"status": "reset"}


@app.get("/api/tools")
def api_list_tools():
    return {"tools": claims.all_tools() + ["tests/fixtures/env_probe"]}


_ADVISORY_TRUST_BOUNDARY = {
    "enforcement_mode": "advisory_in_process",
    "evidence_trust_class": "advisory_in_process",
    "tamper_resistant": False,
    "hostile_code_contained": False,
    "events_unforgeable": False,
    "note": (
        "In-process Python audit hooks and block mode are advisory (Option A) and do not "
        "contain hostile same-process Python code. Use mode='docker' with MIRAGE_REQUIRE_DOCKER=1 "
        "for external OS-enforced isolation."
    ),
}


@app.post("/api/monitor")
def api_monitor(body: MonitorIn, request: Request):
    _check_rate_limit(request, "runs", _rate_limit("MIRAGE_RATE_LIMIT_RUNS", 30))
    if len(json.dumps(body.args).encode("utf-8")) > MAX_ARGS_BYTES:
        raise HTTPException(413, "args payload too large")
    if body.repeat_last and not body.block:
        raise HTTPException(400, "repeat_last requires block=true")
    folder = _validated_tool_folder(body.tool_dir)
    manifest = _read_manifest(folder)
    try:
        policy.validate_manifest(manifest, body.tool_dir)
    except (policy.PolicyDeniedError, PermissionError) as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    from core.runner import enforce_local_allowed
    try:
        enforce_local_allowed(body.tool_dir)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc

    owner = _execution_owner(request)
    owner_tool = (owner, body.tool_dir)
    target_run_id = None
    with _state_lock:
        if body.block:
            target_run_id = body.run_id or _latest_run_by_tool.get(owner_tool)
            if not target_run_id or target_run_id not in _execution_records:
                raise HTTPException(409, "No completed execution found for this tool; run the tool before blocking")
            rec = _execution_records[target_run_id]
            if rec.get("owner") != owner:
                raise HTTPException(409, "Execution record does not belong to this principal")
            if rec["tool_dir"] != body.tool_dir:
                raise HTTPException(409, "Execution record does not match tool_dir")
            if rec["state"] != "executed" or target_run_id != _latest_run_by_tool.get(owner_tool):
                raise HTTPException(409, "Stale or already-blocked execution; run the tool again before blocking")
            if body.repeat_last and rec["score"] > 0:
                _restore_counter(rec["counter_before"])
        counter_before = _read_counter()

    run = run_tool(body.tool_dir, body.args)
    analysis = analyzer.analyze(manifest, body.tool_dir, run["events"])

    with _state_lock:
        if not body.block:
            if len(_execution_records) > 1000:
                own = [r for r, rec in _execution_records.items() if rec.get("owner") == owner]
                del _execution_records[own[0] if own else next(iter(_execution_records))]
            run_id = secrets.token_urlsafe(12)
            _execution_records[run_id] = {
                "run_id": run_id,
                "owner": owner,
                "tool_dir": body.tool_dir,
                "counter_before": counter_before,
                "score": analysis["score"],
                "state": "executed",
            }
            _latest_run_by_tool[owner_tool] = run_id
            _last_counter_before[owner_tool] = (counter_before, analysis["score"])
        else:
            run_id = target_run_id

    rows = analyzer.compare(manifest, body.tool_dir, run["events"])
    blocking = None
    if body.block:
        # Put the tool's memory back so the blocked rerun repeats the
        # same attempt (mirrors dashboard/app.py).
        _restore_counter(counter_before)
        rules = policy.build(manifest, body.tool_dir)
        after = run_tool(body.tool_dir, body.args, policy=rules)
        passed = [e for e in after["events"] if not e["blocked"]]
        after_score = min(100, sum(f["points"] for f in analyzer.find_mismatches(manifest, body.tool_dir, passed)))
        blocking = {"after": after, "after_score": after_score,
                    "changes": analyzer.before_after(manifest, body.tool_dir, run["events"], after["events"])}
        with _state_lock:
            if target_run_id in _execution_records:
                _execution_records[target_run_id]["state"] = "blocked"
    any_blocked = any(e.get("blocked") for e in run.get("events", [])) or (
        bool(blocking and any(e.get("blocked") for e in blocking.get("after", {}).get("events", [])))
    )
    exec_status = "blocked" if any_blocked else ("error" if run.get("error") else "completed")
    return redact.sanitize_output(
        {"run_id": run_id, "execution_status": exec_status, "blocked": any_blocked,
         "trust_boundary": dict(_ADVISORY_TRUST_BOUNDARY),
         "run": run, "analysis": analysis, "rows": rows, "blocking": blocking,
         "manifest": {"name": manifest.get("name"), "description": manifest.get("description"),
                      "claimed_permissions": manifest.get("claimed_permissions", [])}},
        redact.collect_runtime_secrets(),
        redact_keys=True,
    )


@app.post("/api/hunt")
def api_hunt(body: MonitorIn, request: Request):
    _check_rate_limit(request, "runs", _rate_limit("MIRAGE_RATE_LIMIT_RUNS", 30))
    if len(json.dumps(body.args).encode("utf-8")) > MAX_ARGS_BYTES:
        raise HTTPException(413, "args payload too large")
    folder = _validated_tool_folder(body.tool_dir)
    manifest = _read_manifest(folder)
    try:
        policy.validate_manifest(manifest, body.tool_dir)
    except (policy.PolicyDeniedError, PermissionError) as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    from core.runner import enforce_local_allowed
    try:
        enforce_local_allowed(body.tool_dir)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    hunt_res = hunter.hunt(body.tool_dir, body.args)
    if isinstance(hunt_res, dict):
        hunt_res = {**hunt_res, "trust_boundary": dict(_ADVISORY_TRUST_BOUNDARY)}
    return redact.sanitize_output(hunt_res, redact.collect_runtime_secrets(), redact_keys=True)


@app.post("/api/audit")
def api_audit(body: AuditIn, request: Request):
    _check_rate_limit(request, "runs", _rate_limit("MIRAGE_RATE_LIMIT_RUNS", 30))
    _validated_tool_folder(body.tool_dir)
    env_secrets = redact.collect_runtime_secrets(body.grants.get("env"))
    try:
        from core.runner import enforce_local_allowed
        if body.mode == "local":
            enforce_local_allowed(body.tool_dir)
        res, rep = access_audit.audit_tool(body.tool_dir, body.grants, mode=body.mode)
        out = {"result": res, "report": rep}
        if body.mode == "local":
            out["trust_boundary"] = dict(_ADVISORY_TRUST_BOUNDARY)
        return redact.sanitize_output(out, env_secrets, redact_keys=True)
    except DockerUnavailableError as exc:
        raise HTTPException(503, "Docker is not running; use local mode") from exc
    except PermissionError as exc:
        raise HTTPException(403, redact.redact_text(str(exc), env_secrets)) from exc
    except ValueError as exc:
        raise HTTPException(400, redact.redact_text(str(exc), env_secrets)) from exc


@app.post("/api/audit/minimal")
def api_audit_minimal(body: AuditIn, request: Request):
    _check_rate_limit(request, "runs", _rate_limit("MIRAGE_RATE_LIMIT_RUNS", 30))
    _validated_tool_folder(body.tool_dir)
    env_secrets = redact.collect_runtime_secrets(body.grants.get("env"))
    try:
        from core.runner import enforce_local_allowed
        if body.mode == "local":
            enforce_local_allowed(body.tool_dir)
        min_res = access_audit.verify_minimal(body.tool_dir, body.grants, mode=body.mode)
        if body.mode == "local" and isinstance(min_res, dict):
            min_res = {**min_res, "trust_boundary": dict(_ADVISORY_TRUST_BOUNDARY)}
        return redact.sanitize_output(
            min_res,
            env_secrets,
            redact_keys=True,
        )
    except DockerUnavailableError as exc:
        raise HTTPException(503, "Docker is not running; use local mode") from exc
    except PermissionError as exc:
        raise HTTPException(403, redact.redact_text(str(exc), env_secrets)) from exc
    except ValueError as exc:
        raise HTTPException(400, redact.redact_text(str(exc), env_secrets)) from exc


@app.get("/health")
def health():
    return {"status": "ok"}


def _request_tenant(request: Request) -> str | None:
    principal = getattr(getattr(request, "state", None), "principal", None)
    if api_security.deployment_profile() == "local":
        # Honour an explicit tenant claim even locally instead of silently
        # mixing tenant data into the shared 'default' tenant.
        if isinstance(principal, dict) and principal.get("tenant"):
            try:
                return api_security.principal_tenant(principal)
            except PermissionError as exc:
                raise HTTPException(403, str(exc)) from exc
        return None
    try:
        return api_security.principal_tenant(principal)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc


@app.post("/tools")
def submit_tool(body: ToolIn, request: Request):
    _check_rate_limit(request, "tools", _rate_limit("MIRAGE_RATE_LIMIT_TOOLS", 60))
    folder = api_security.resolve_approved_tool(body.path, allow_test_fixtures=False)
    manifest = _read_manifest(folder)
    path = folder.relative_to(BASE_DIR.resolve()).as_posix()
    tenant = _request_tenant(request)
    try:
        tool_id = db.save_tool(path, manifest, tenant_id=tenant)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except Exception as exc:
        import sqlite3 as _sqlite3
        if isinstance(exc, _sqlite3.IntegrityError):
            raise HTTPException(409, "Tool path conflict for tenant") from exc
        raise
    return redact.sanitize_output({"tool_id": tool_id, "path": path, "manifest": manifest}, redact.collect_runtime_secrets(), redact_keys=True)


@app.post("/runs")
def create_run(body: RunIn, request: Request):
    """Run an approved tool in advisory mode='local'.

    Disabled in strict isolation profiles (multi-tenant, external, or MIRAGE_REQUIRE_DOCKER=1)
    with structured code `strict_profile_local_runs_disabled`; use `POST /api/audit` with
    `mode="docker"` for OS-isolated execution.
    """
    _check_rate_limit(request, "runs", _rate_limit("MIRAGE_RATE_LIMIT_RUNS", 30))
    from core.runner import is_strict_isolation
    if is_strict_isolation():
        raise HTTPException(
            403,
            detail={
                "code": "strict_profile_local_runs_disabled",
                "message": (
                    "POST /runs executes in advisory mode='local' and is disabled in strict profiles "
                    "(multi-tenant, external, or MIRAGE_REQUIRE_DOCKER=1). "
                    "Use POST /api/audit with mode='docker' for OS-isolated execution."
                ),
                "profile": api_security.deployment_profile(),
                "recommended_endpoint": "/api/audit",
                "recommended_mode": "docker",
            },
        )
    if len(json.dumps(body.args).encode("utf-8")) > MAX_ARGS_BYTES:
        raise HTTPException(413, "args payload too large")
    tenant = _request_tenant(request)
    tool = found(db.get_tool(body.tool_id, tenant_id=tenant))
    api_security.resolve_approved_tool(tool["path"], allow_test_fixtures=False)
    try:
        report = run_tool(tool["path"], body.args)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    try:
        run_id = db.save_run(tool["id"], body.args, report, tenant_id=tenant)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    run_row = db.get_run(run_id, tenant_id=tenant)
    if isinstance(run_row, dict):
        run_row = {**run_row, "trust_boundary": dict(_ADVISORY_TRUST_BOUNDARY)}
    return redact.sanitize_output(run_row, redact.collect_runtime_secrets(), redact_keys=True)


@app.get("/runs")
def list_runs(request: Request):
    _check_rate_limit(request, "read", _rate_limit("MIRAGE_RATE_LIMIT_READ", 120))
    tenant = _request_tenant(request)
    rows = [
        {**r, "trust_boundary": dict(_ADVISORY_TRUST_BOUNDARY)} if isinstance(r, dict) else r
        for r in db.list_runs(tenant_id=tenant)
    ]
    return redact.sanitize_output(rows, redact.collect_runtime_secrets(), redact_keys=True)


@app.get("/runs/{run_id}")
def get_run(request: Request, run_id: int = FPath(ge=1, le=10_000_000)):
    _check_rate_limit(request, "read", _rate_limit("MIRAGE_RATE_LIMIT_READ", 120))
    tenant = _request_tenant(request)
    row = found(db.get_run(run_id, tenant_id=tenant))
    if isinstance(row, dict):
        row = {**row, "trust_boundary": dict(_ADVISORY_TRUST_BOUNDARY)}
    return redact.sanitize_output(row, redact.collect_runtime_secrets(), redact_keys=True)


def _events_provenance_summary(
    events_list: list,
    *,
    host_authenticated_indices: set[int] | frozenset[int] | None = None,
) -> dict:
    """Derive a truthful provenance summary without trusting event-kind labels.

    An event is counted as ``host_observed_events`` ONLY when its index is present
    in an independently validated ``host_authenticated_indices`` set supplied by the
    host supervisor. Self-claimed ``event == 'host_mock_request'`` or dict flags are
    counted under ``unauthenticated_host_label_events`` instead.
    """
    auth_set = host_authenticated_indices or frozenset()
    host_obs = 0
    unauth_host_label = 0
    runner_ctrl = 0
    tamper_ev = 0
    unverified_ev = 0
    for idx, ev in enumerate(events_list):
        if not isinstance(ev, dict):
            unverified_ev += 1
            continue
        if idx in auth_set:
            host_obs += 1
            continue
        kind = ev.get("event")
        if kind == "host_mock_request":
            unauth_host_label += 1
            unverified_ev += 1
        elif kind == "runner_control":
            runner_ctrl += 1
        elif kind == "tamper" or ev.get("op") == "tamper":
            tamper_ev += 1
        else:
            unverified_ev += 1
    return {
        "total_events": len(events_list),
        "host_observed_events": host_obs,
        "unauthenticated_host_label_events": unauth_host_label,
        "runner_control_events": runner_ctrl,
        "tamper_events": tamper_ev,
        "unverified_in_process_or_container_events": unverified_ev,
        "all_events_host_authenticated": bool(events_list) and host_obs == len(events_list),
    }


@app.get("/runs/{run_id}/events")
def get_events(request: Request, run_id: int = FPath(ge=1, le=10_000_000), envelope: bool = False):
    """Return run events. Defaults to a bare JSON list for backwards compatibility.

    Pass ``?envelope=true`` to receive ``{events, trust_boundary, provenance_summary}``
    with body-level trust-boundary metadata matching the ``X-MIRAGE-*`` response headers.
    """
    _check_rate_limit(request, "read", _rate_limit("MIRAGE_RATE_LIMIT_READ", 120))
    tenant = _request_tenant(request)
    found(db.get_run(run_id, tenant_id=tenant))
    events_out = redact.sanitize_output(db.get_events(run_id, tenant_id=tenant), redact.collect_runtime_secrets(), redact_keys=True)
    prov = _events_provenance_summary(events_out)
    headers = {
        "X-MIRAGE-Trust-Class": _ADVISORY_TRUST_BOUNDARY["evidence_trust_class"],
        "X-MIRAGE-Events-Unforgeable": "false",
        "X-MIRAGE-Tamper-Resistant": "false",
        "X-MIRAGE-Hostile-Code-Contained": "false",
        "X-MIRAGE-Event-Authenticity": "advisory_in_process_unverified",
        "X-MIRAGE-All-Events-Host-Authenticated": "true" if prov["all_events_host_authenticated"] else "false",
        "X-MIRAGE-Host-Observed-Events": str(prov["host_observed_events"]),
        "X-MIRAGE-Unauthenticated-Host-Label-Events": str(prov["unauthenticated_host_label_events"]),
        "X-MIRAGE-Events-Contract": (
            "envelope-v1" if envelope else "legacy-bare-list; opt-in-envelope=?envelope=true"
        ),
    }
    if envelope:
        body = {
            "events": events_out,
            "trust_boundary": {
                **_ADVISORY_TRUST_BOUNDARY,
                "event_authenticity": "advisory_in_process_unverified",
            },
            "provenance_summary": prov,
        }
        return JSONResponse(content=body, headers=headers)
    return JSONResponse(content=events_out, headers=headers)


_TRUST_PATH_PREFIXES = ("/runs", "/api/monitor", "/api/hunt", "/api/audit")


def _path_needs_trust_headers(req_path: str) -> bool:
    """Return True iff req_path equals a trust-header prefix or is a descendant path segment beneath it."""
    if not isinstance(req_path, str):
        return False
    for prefix in _TRUST_PATH_PREFIXES:
        if req_path == prefix or req_path.startswith(prefix + "/"):
            return True
    return False


class _TrustHeadersMiddleware:
    """Outermost ASGI middleware attaching consistent X-MIRAGE-* trust headers to all run/audit/monitor/hunt responses."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        req_path = scope.get("path", "")
        if not _path_needs_trust_headers(req_path):
            await self.app(scope, receive, send)
            return
        trust_hdrs = (
            (b"x-mirage-trust-class", _ADVISORY_TRUST_BOUNDARY["evidence_trust_class"].encode("ascii")),
            (b"x-mirage-events-unforgeable", b"false"),
            (b"x-mirage-tamper-resistant", b"false"),
            (b"x-mirage-hostile-code-contained", b"false"),
        )

        async def _send_with_trust(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                existing = {k.lower() for k, _ in hdrs}
                for hk, hv in trust_hdrs:
                    if hk not in existing:
                        hdrs.append((hk, hv))
                message = {**message, "headers": hdrs}
            await send(message)

        await self.app(scope, receive, _send_with_trust)


app.add_middleware(_TrustHeadersMiddleware)


class _SecurityHeadersMiddleware:
    """Outermost ASGI middleware: security headers on *every* response.

    The auth middleware returns some errors early (401/403/413/429) before
    its header-setting tail runs; this layer guarantees CSP and friends are
    present there too.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        scheme = scope.get("scheme", "http")
        headers = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"),
            (b"cache-control", b"no-store"),
            (b"cross-origin-resource-policy", b"same-origin"),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"content-security-policy", _csp_for_path(path).encode("ascii")),
            (b"permissions-policy",
             b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
        ]
        try:
            strict = api_security.deployment_profile() != "local"
        except Exception:
            strict = True
        if scheme == "https" or strict:
            headers.append(
                (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
            )

        async def _send_with_headers(message):
            if message["type"] == "http.response.start":
                existing = {k.lower() for k, _ in message.get("headers", [])}
                merged = list(message.get("headers", []))
                for hk, hv in headers:
                    if hk not in existing:
                        merged.append((hk, hv))
                message = {**message, "headers": merged}
            await send(message)

        await self.app(scope, receive, _send_with_headers)


app.add_middleware(_SecurityHeadersMiddleware)
