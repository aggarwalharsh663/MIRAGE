"""Centralized secret redaction and process-argument sanitization."""
from __future__ import annotations

import os
import re
from typing import Any, Iterable

REDACTED = "[REDACTED]"
MAX_TEXT_CHARS = 256 * 1024
MAX_DEPTH = 32

_SYSTEM_SECRET_ENV_VARS = (
    "LLM_API_KEY",
    "MIRAGE_API_TOKEN",
    "MIRAGE_SESSION_SECRET",
    "MIRAGE_EVIDENCE_KEY",
    "MIRAGE_DB_KEY",
    "MIRAGE_LAUNCH_TOKEN",
    "DATABASE_URL",
)

_NON_SECRET_ENV_KEYS = frozenset({
    "MIRAGE_DECOY_ENV",
    "HOME",
    "USERPROFILE",
    "MIRAGE_FAKE_HOME",
    "FAKE_DATE",
    "TZ",
    "LC_ALL",
    "LANG",
    "PATH",
    "PYTHONPATH",
    "PYTHONNOUSERSITE",
    "PYTHONIOENCODING",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
})

_SENSITIVE_ENV_NAME_RE = re.compile(
    r"(?:KEY|SECRET|TOKEN|PASS|PWD|AUTH|CRED|PRIVATE|COOKIE|SESSION|DSN|DATABASE_URL|DB_URL)",
    re.I,
)

SENSITIVE_FIELD_REGISTRY: dict[str, tuple[str, ...]] = {
    "passwords": (
        "password", "passwords", "password_hash", "passwd", "pwd", "passphrase",
        "db_password", "database_password", "mysql_password", "postgres_password",
        "pgpassword", "redis_password", "smtp_password", "admin_password",
        "user_password", "client_password",
    ),
    "api_keys": (
        "api_key", "api_keys", "api_key_list", "api_keys_list", "apikey", "apikeys", "x_api_key", "api_secret", "openai_api_key",
        "anthropic_api_key", "gemini_api_key", "stripe_api_key",
        "private_api_key", "service_api_key",
    ),
    "tokens": (
        "token", "tokens", "bearer", "bearers", "access_token", "refresh_token", "auth_token", "bearer_token",
        "id_token", "oauth_token", "csrf_token", "xsrf_token", "jwt_token",
        "github_token", "x_auth_token", "x_access_token", "x_csrf_token",
        "reset_token", "verification_token",
    ),
    "auth_headers": (
        "authorization", "proxy_authorization", "cookie", "cookies", "cookie_value", "set_cookie",
        "www_authenticate",
    ),
    "private_and_signing_keys": (
        "private_key", "private_keys", "signing_key", "signing_keys", "encryption_key", "master_key", "secret_key", "secret_keys", "auth_key",
        "ssh_key", "hmac_key", "jwt_secret", "webhook_secret", "shared_secret",
    ),
    "client_and_session_secrets": (
        "secret", "secrets", "client_secret", "session_secret", "session_key", "session_keys", "app_secret",
        "session", "session_id", "sid",
    ),
    "credentials_and_db": (
        "credential", "credentials", "creds", "access_key", "access_key_id",
        "secret_access_key", "aws_access_key_id", "aws_secret_access_key",
        "aws_session_token", "connection_string", "database_url", "db_url",
        "dsn", "pg_dsn",
    ),
    "codes_and_recovery": (
        "jwt", "otp", "pin", "cvv", "ssn", "seed_phrase", "mnemonic",
        "recovery_code", "auth_code", "verification_code", "totp_secret",
    ),
}

_SENSITIVE_FIELD_NAMES = frozenset(
    name for group in SENSITIVE_FIELD_REGISTRY.values() for name in group
)

SENSITIVE_FIELD_RE = re.compile(
    r"^(?:.*_)?"
    r"(?:passwords?|password_hash|passwd|pwd|passphrase|secrets?|tokens?|bearers?|api_keys?(?:_list)?|apikeys?|access_keys?|"
    r"access_key_id|secret_access_key|secret_keys?|auth_keys?|auth_tokens?|authorization|proxy_authorization|"
    r"credential|credentials|creds|private_keys?|signing_keys?|encryption_keys?|master_keys?|ssh_keys?|"
    r"hmac_keys?|session|session_id|session_keys?|sid|cookie|cookies|cookie_values?|set_cookie|www_authenticate|"
    r"connection_string|database_url|db_url|dsn|api_secret|pgpassword|"
    r"jwt|otp|pin|cvv|ssn|seed_phrase|mnemonic|recovery_codes?|auth_codes?|"
    r"verification_codes?|totp_secret)"
    r"(?:_hash|_lists*|_values?)?$"
)


def _normalize_field_name(key: str) -> str:
    s = key.strip()
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _is_sensitive_field(key: str) -> bool:
    norm = _normalize_field_name(key)
    if not norm:
        return False
    return norm in _SENSITIVE_FIELD_NAMES or bool(SENSITIVE_FIELD_RE.match(norm))


def collect_runtime_secrets(
    extra_env: dict[str, Any] | None = None,
    *,
    extra_secrets: Iterable[str] = (),
) -> tuple[str, ...]:
    """Build the complete deduplicated set of system, granted, and extra secrets."""
    found: set[str] = set()
    for s in extra_secrets:
        if isinstance(s, str) and len(s) >= 4:
            found.add(s)
    for k in _SYSTEM_SECRET_ENV_VARS:
        v = os.environ.get(k)
        if isinstance(v, str) and len(v) >= 4:
            found.add(v)
    for k, v in os.environ.items():
        if k not in _NON_SECRET_ENV_KEYS and _SENSITIVE_ENV_NAME_RE.search(k):
            if isinstance(v, str) and len(v) >= 6:
                found.add(v)
    if isinstance(extra_env, dict):
        for k, v in extra_env.items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            if k in _NON_SECRET_ENV_KEYS:
                continue
            if _SENSITIVE_ENV_NAME_RE.search(k) or _is_sensitive_field(k):
                if len(v) >= 4:
                    found.add(v)
            elif len(v) >= 6:
                found.add(v)
    return tuple(sorted(found, key=len, reverse=True))


_TEXT_KEY_GROUP = (
    # Multi-word forms first ("api key = ...", "private key: ...").
    r"(?:(?:api|private|secret|access|signing|encryption|master|ssh|hmac|auth)[ ]keys?|"
    r"(?:access|refresh|auth|bearer|session|id|csrf|oauth)[ ]tokens?|"
    r"client[ ]secret|seed[ ]phrase|recovery[ ]codes?|verification[ ]codes?|"
    r"database[ ]url|connection[ ]string|"
    r"[A-Za-z0-9_-]{0,32}(?:passwords?(?:[_-]?hash)?|passwd|passphrase|secrets?|tokens?|bearers?|"
    r"api[_-]?keys?(?:[_-]?list)?|apikeys?|access[_-]?keys?(?:[_-]?id)?|secret[_-]?access[_-]?key|"
    r"secret[_-]?keys?|auth[_-]?keys?|private[_-]?keys?|signing[_-]?keys?|encryption[_-]?keys?|"
    r"master[_-]?keys?|ssh[_-]?keys?|hmac[_-]?keys?|auth[_-]?tokens?|credential(?:s)?|"
    r"session(?:[_-]?id|[_-]?keys?)?|connection[_-]?string|database[_-]?url|db[_-]?url|"
    r"seed[_-]?phrase|mnemonic|recovery[_-]?codes?|auth[_-]?codes?|"
    r"verification[_-]?codes?|totp[_-]?secret)|"
    r"authorization|proxy[_-]?authorization|www[_-]?authenticate|x-api-key|"
    r"x-auth-token|x-access-token|x-csrf-token|set[_-]?cookie|cookie(?:[_-]?values?|s)?|"
    # Short names need a separator/start boundary so "spin"/"shipping" stay readable.
    r"(?:[A-Za-z0-9_-]{1,32}[_-])?(?:jwt|otp|pin|cvv|ssn)|"
    r"pwd|pgpassword|pg[_-]?dsn|dsn|creds|sid)(?:[_-]?(?:lists*|values?))?"
)

_SECRET_PATTERNS = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), rf"\1{REDACTED}"),
    (re.compile(r"(?i)(Token\s+)[A-Za-z0-9._~+/=-]{6,}"), rf"\1{REDACTED}"),
    (re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{6,}"), rf"\1{REDACTED}"),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{0,19}://[^:\s/@]+:)([^@\s/]+)(@)"), rf"\1{REDACTED}\3"),
    # Escaped JSON string: \"password\": \"my-secret\"
    (re.compile(rf'(?i)(\\"{ _TEXT_KEY_GROUP }\\"\s*:\s*\\")((?:\\\\.|[^"\\])+)(\\")'), rf"\1{REDACTED}\3"),
    # Double-quoted value (with optional single/double quotes around key, supports = or :, handles \" escapes)
    (re.compile(rf'(?i)(?<![A-Za-z0-9_])(["\']?{_TEXT_KEY_GROUP}["\']?\s*[=:]\s*")((?:\\.|[^"\\])+)(")'), rf"\1{REDACTED}\3"),
    # Single-quoted value (with optional single/double quotes around key, supports = or :, handles \' escapes)
    (re.compile(rf"(?i)(?<![A-Za-z0-9_])([\"']?{_TEXT_KEY_GROUP}[\"']?\s*[=:]\s*')((?:\\.|[^'\\])+)(')"), rf"\1{REDACTED}\3"),
    # Unquoted key=value or key: value fallback (never consumes quotes or surrounding punctuation)
    (re.compile(rf"(?i)\b({_TEXT_KEY_GROUP}\s*[=:]\s*)([^\s,;\"'}}\]]+)"), rf"\1{REDACTED}"),
    # CLI flags with space-separated values: --password SECRET / --api-key SECRET
    (re.compile(r"(?i)(--(?:password|passwd|passphrase|api[-_]?key|access[-_]?key|secret|token|auth|credential|private[-_]?key)[A-Za-z0-9_-]*[ \t]+)([^\s'\"]+)"), rf"\1{REDACTED}"),
    # "password is SECRET" prose form
    (re.compile(rf"(?i)\b({_TEXT_KEY_GROUP}\s+is\s+)([^\s,;\"'}}\]]+)"), rf"\1{REDACTED}"),
    (re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)"), rf"\1{REDACTED}"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), REDACTED),
)


def redact_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Scrub explicit secret strings and known secret patterns from text."""
    if not isinstance(text, str) or not text:
        return text
    out = text[: MAX_TEXT_CHARS * 2] if len(text) > MAX_TEXT_CHARS * 2 else text
    # Scrub longest explicit secrets first; ignore trivial <4 char values.
    unique = sorted({s for s in secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True)
    for secret in unique:
        if secret in out:
            out = out.replace(secret, REDACTED)
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _redact_all_values(obj: Any, _depth: int = 0) -> Any:
    """Recursively replace all leaf values inside a sensitive container with REDACTED."""
    if _depth >= MAX_DEPTH:
        return REDACTED
    if isinstance(obj, dict):
        return {k: _redact_all_values(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_all_values(v, _depth + 1) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_all_values(v, _depth + 1) for v in obj)
    return REDACTED


def redact_value(obj: Any, secrets: Iterable[str] = (), *, redact_keys: bool = True, _depth: int = 0) -> Any:
    """Recursively redact secrets in nested dicts/lists/tuples/strings without mutating input."""
    if _depth >= MAX_DEPTH:
        return REDACTED
    secret_list = tuple(s for s in secrets if isinstance(s, str) and len(s) >= 4)
    if isinstance(obj, str):
        return redact_text(obj, secret_list)
    if isinstance(obj, bytes):
        decoded = obj.decode("utf-8", errors="replace")
        return redact_text(decoded, secret_list).encode("utf-8")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            clean_k = redact_text(k, secret_list) if isinstance(k, str) else k
            if redact_keys and isinstance(k, str) and _is_sensitive_field(k):
                out[clean_k] = _redact_all_values(v, _depth + 1) if isinstance(v, (dict, list, tuple)) else REDACTED
            else:
                out[clean_k] = redact_value(v, secret_list, redact_keys=redact_keys, _depth=_depth + 1)
        return out
    if isinstance(obj, list):
        return [redact_value(v, secret_list, redact_keys=redact_keys, _depth=_depth + 1) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_value(v, secret_list, redact_keys=redact_keys, _depth=_depth + 1) for v in obj)
    return obj


def sanitize_output(
    obj: Any,
    secrets: Iterable[str] = (),
    *,
    redact_keys: bool = True,
    max_chars: int = MAX_TEXT_CHARS,
    _depth: int = 0,
) -> Any:
    """Consistent output-sanitization boundary: recursively redact secrets and bound string size."""
    if _depth >= MAX_DEPTH:
        return REDACTED
    cleaned = redact_value(obj, secrets, redact_keys=redact_keys) if _depth == 0 else obj
    if isinstance(cleaned, str):
        return cleaned[:max_chars] + ("...[truncated]" if len(cleaned) > max_chars else "")
    if isinstance(cleaned, dict):
        return {k: sanitize_output(v, (), redact_keys=False, max_chars=max_chars, _depth=_depth + 1) for k, v in cleaned.items()}
    if isinstance(cleaned, list):
        return [sanitize_output(v, (), redact_keys=False, max_chars=max_chars, _depth=_depth + 1) for v in cleaned]
    if isinstance(cleaned, tuple):
        return tuple(sanitize_output(v, (), redact_keys=False, max_chars=max_chars, _depth=_depth + 1) for v in cleaned)
    return cleaned


def redact_grants(grants: dict[str, Any]) -> dict[str, Any]:
    """Return a safe copy of a grants dict with capability secret values replaced."""
    if not isinstance(grants, dict):
        return {}
    env = grants.get("env") or {}
    return {
        "env": {str(k): REDACTED for k in env} if isinstance(env, dict) else {},
        "files": list(grants.get("files") or []),
        "network": list(grants.get("network") or []),
    }


def _decode_token(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _extract_first_cmdline_token(text: str) -> tuple[str, bool]:
    """Extract the first executable token from a command line, preserving quoted paths with spaces.

    Fail closed on malformed quoting: an unmatched quote must never return the
    whole remainder (that would leak every following argument into the evidence
    target), and a closing quote glued to more non-space text (``"git"evil``)
    is one shell word, not the quoted part alone.
    """
    s = text.strip()
    if not s:
        return "", False
    if s[0] in ('"', "'"):
        q = s[0]
        end = -1
        i = 1
        while i < len(s):
            if q == '"' and s[i] == "\\" and i + 1 < len(s) and s[i + 1] == '"':
                i += 2  # escaped quote inside a double-quoted token
                continue
            if s[i] == q:
                end = i
                break
            i += 1
        if end != -1 and (end + 1 == len(s) or s[end + 1].isspace()):
            return s[1:end], bool(s[end + 1:].strip())
        # Unmatched quote, or quoted prefix glued to more text: fall back to
        # the first whitespace-delimited token and mark the rest as arguments
        # so the caller redacts them.
        if end == -1 and len(s) > 1 and s[1].isspace():
            return "", True  # quoted token starts with space: no exe token
        parts = s[1:].split(None, 1) if end == -1 else s.split(None, 1)
        if not parts:
            return "", False
        return parts[0], len(parts) > 1
    parts = s.split(None, 1)
    return parts[0], len(parts) > 1


def format_process_event(event_name: str, args: tuple[Any, ...], secrets: Iterable[str] = ()) -> str:
    """Format a PROCESS_EVENTS target keeping only the command/executable and redacting all arguments.

    Preserves the `event_name: (<cmd_or_list>,)` tuple shape expected by core.policy._extract_command.
    """
    sanitized_args: tuple[Any, ...] = ()
    if isinstance(args, tuple) and args:
        first = args[0]
        if event_name == "subprocess.Popen" and first is None and len(args) > 1:
            first = args[1]
        if event_name == "_winapi.CreateProcess":
            app = _decode_token(first) if isinstance(first, (str, bytes)) and first else ""
            cmd_line = _decode_token(args[1]) if len(args) > 1 and isinstance(args[1], (str, bytes)) and args[1] else ""
            tok = app or (_extract_first_cmdline_token(cmd_line)[0] if cmd_line.strip() else "")
            sanitized_args = (f"{tok} {REDACTED}".strip(),) if tok else (REDACTED,)
        elif isinstance(first, (list, tuple)) and first:
            if isinstance(first[0], (str, bytes)):
                cmd = _decode_token(first[0])
                sanitized_args = ([cmd, REDACTED] if len(first) > 1 else [cmd],)
            else:
                sanitized_args = (REDACTED,)
        elif isinstance(first, (str, bytes)):
            cmd, _has_more = _extract_first_cmdline_token(_decode_token(first))
            if not cmd:
                sanitized_args = ("",)
            else:
                # Always append the marker, even with no arguments: policy
                # strips exactly one trailing marker, so an executable whose
                # name itself ends in " [REDACTED]" cannot spoof a bare
                # allowed command (it round-trips with a double marker).
                sanitized_args = (f"{cmd} {REDACTED}",)
        else:
            sanitized_args = (REDACTED,)
    return redact_text(f"{event_name}: {sanitized_args!r}"[:300], secrets)
