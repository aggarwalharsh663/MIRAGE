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
    r"(?:KEY|SECRET|TOKEN|PASS|PWD|AUTH|CRED|PRIVATE|COOKIE|SESSION|DSN|DATABASE_URL|DB_URL|"
    r"OTP|TOTP|MFA|SIGNATURE|(?:^|_)SIG(?:_|$)|ACCOUNT_KEY|CONNECTION_STRING)",
    re.I,
)

SENSITIVE_FIELD_REGISTRY: dict[str, tuple[str, ...]] = {
    "passwords": (
        "password", "passwords", "password_hash", "passwd", "passwd_hash", "pwd", "passphrase",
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
        "session_cookie", "session_cookies", "session_cookie_value",
        "www_authenticate",
    ),
    "private_and_signing_keys": (
        "private_key", "private_keys", "private_key_pem", "private_key_der",
        "signing_key", "signing_keys", "encryption_key", "master_key", "secret_key", "secret_keys", "auth_key",
        "ssh_key", "hmac_key", "jwt_secret", "webhook_secret", "shared_secret",
        # Azure-style storage keys and other named key material.  ``public_key``
        # is deliberately absent: it is not secret and stays readable.
        "account_key", "account_keys", "storage_account_key", "primary_key",
        "secondary_key", "license_key", "activation_key", "consumer_key",
        "app_key", "application_key", "service_key", "tenant_key",
        "signature", "sig", "shared_access_signature", "access_signature",
        "x_amz_signature", "auth",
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
        "jwt", "otp", "otp_code", "pin", "pin_code", "cvv", "cvv_code", "cvc",
        "ssn", "seed_phrase", "mnemonic",
        "recovery_code", "auth_code", "verification_code", "totp_secret",
        "totp", "totp_code", "mfa_code", "2fa_code", "security_code", "access_code",
        "reset_code", "authorization_code",
    ),
}

_SENSITIVE_FIELD_NAMES = frozenset(
    name for group in SENSITIVE_FIELD_REGISTRY.values() for name in group
)

SENSITIVE_FIELD_RE = re.compile(
    r"^(?:.*_)?"
    r"(?:passwords?|password_hash|passwd|pwd|passphrase|secrets?|tokens?|bearers?|api_keys?(?:_list)?|apikeys?|access_keys?|"
    r"access_key_id|secret_access_key|secret_keys?|auth_keys?|auth_tokens?|authorization|proxy_authorization|auth|"
    r"credential|credentials|creds|private_keys?|signing_keys?|encryption_keys?|master_keys?|ssh_keys?|"
    r"hmac_keys?|account_keys?|storage_account_key|primary_key|secondary_key|license_key|activation_key|"
    r"consumer_key|app_key|application_key|service_key|tenant_key|"
    r"signature|sig|shared_access_signature|access_signature|x_amz_signature|"
    r"session|session_id|session_keys?|sid|cookie|cookies|cookie_values?|set_cookie|www_authenticate|"
    r"connection_string|database_url|db_url|dsn|api_secret|pgpassword|"
    r"jwt|otp|otp_codes?|pin|pin_codes?|cvv|cvv_codes?|cvc|ssn|seed_phrase|mnemonic|recovery_codes?|auth_codes?|"
    r"verification_codes?|totp|totp_codes?|totp_secret|mfa_codes?|2fa_codes?|security_codes?|"
    r"access_codes?|reset_codes?|authorization_codes?)"
    r"(?:_hash|_pem|_der|_lists*|_values*)?$"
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
    r"(?:(?:api|private|secret|access|signing|encryption|master|ssh|hmac|auth|account|"
    r"storage[ ]account|primary|secondary|license|activation|consumer|app|application|"
    r"service|tenant)[ ]keys?(?:[ ](?:pem|der))?|"
    r"(?:access|refresh|auth|bearer|session|id|csrf|oauth)[ ]tokens?|"
    r"client[ ]secret|seed[ ]phrase|(?:recovery|verification|otp|totp|mfa|2fa|security|"
    r"access|reset|authorization|auth|pin|cvv)[ ]codes?|shared[ ]access[ ]signature|"
    r"database[ ]url|connection[ ]string|"
    r"[A-Za-z0-9_-]{0,32}(?:passwords?(?:[_-]?hash)?|passwd(?:[_-]?hash)?|passphrase|secrets?|tokens?|bearers?|"
    r"api[_-]?keys?(?:[_-]?list)?|apikeys?|access[_-]?keys?(?:[_-]?id)?|secret[_-]?access[_-]?key|"
    r"secret[_-]?keys?|auth[_-]?keys?|private[_-]?keys?(?:[_-]?(?:pem|der))?|signing[_-]?keys?|encryption[_-]?keys?|"
    r"master[_-]?keys?|ssh[_-]?keys?|hmac[_-]?keys?|account[_-]?keys?|"
    r"storage[_-]?account[_-]?key|primary[_-]?key|secondary[_-]?key|license[_-]?key|"
    r"activation[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|"
    r"service[_-]?key|tenant[_-]?key|shared[_-]?access[_-]?signature|"
    r"access[_-]?signature|x[_-]?amz[_-]?signature|signature|auth[_-]?tokens?|credential(?:s)?|"
    r"session(?:[_-]?id|[_-]?keys?|[_-]?cookies?(?:[_-]?values?)?)?|connection[_-]?string|database[_-]?url|db[_-]?url|"
    r"seed[_-]?phrase|mnemonic|recovery[_-]?codes?|auth[_-]?codes?|"
    r"verification[_-]?codes?|otp[_-]?codes?|totp[_-]?codes?|totp[_-]?secret|"
    r"mfa[_-]?codes?|2fa[_-]?codes?|security[_-]?codes?|access[_-]?codes?|"
    r"reset[_-]?codes?|authorization[_-]?codes?|pin[_-]?codes?|cvv[_-]?codes?)|"
    r"authorization|proxy[_-]?authorization|www[_-]?authenticate|x-api-key|"
    r"x-auth-token|x-access-token|x-csrf-token|set[_-]?cookie|(?:session[_-]?)?cookie(?:[_-]?values?|s)?|"
    # Short names need a separator/start boundary so "spin"/"shipping" stay readable.
    r"(?:[A-Za-z0-9_-]{1,32}[_-])?(?:jwt|otp|totp|pin|cvv|cvc|ssn|sig)|"
    r"auth|pwd|pgpassword|pg[_-]?dsn|dsn|creds|sid)(?:[_-]?(?:lists*|values*))?"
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
    (re.compile(r"(?i)(--(?:password|passwd(?:[-_]?hash)?|passphrase|api[-_]?key|access[-_]?key|account[-_]?key|"
                r"secret|token|auth(?:[-_]?code)?|credential|private[-_]?key(?:[-_]?(?:pem|der))?|"
                r"(?:session[-_]?)?cookie(?:[-_]?value)?|otp(?:[-_]?code)?|"
                r"totp(?:[-_]?code)?|mfa[-_]?code|2fa[-_]?code|pin(?:[-_]?code)?|cvv|"
                r"sig|signature|shared[-_]?access[-_]?signature)[A-Za-z0-9_-]*[ \t]+)([^\s'\"]+)"),
     rf"\1{REDACTED}"),
    # "password is/was SECRET" prose forms (also "password is: SECRET",
    # 'password was "SECRET"').  The verb forms are neighbours of the
    # original "is" pattern; without them the value leaked verbatim.
    (re.compile(rf'(?i)\b({_TEXT_KEY_GROUP}\s+(?:is|was|were|equals?)(?:\s*:\s*|\s+)")((?:\\.|[^"\\])+)(")'),
     rf"\1{REDACTED}\3"),
    (re.compile(rf"(?i)\b({_TEXT_KEY_GROUP}\s+(?:is|was|were|equals?)(?:\s*:\s*|\s+)')((?:\\.|[^'\\])+)(')"),
     rf"\1{REDACTED}\3"),
    (re.compile(rf"(?i)\b({_TEXT_KEY_GROUP}\s+(?:is|was|were|equals?)(?:\s*:\s*|\s+))([^\s,;\"'}}\]]+)"),
     rf"\1{REDACTED}"),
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



ARGS_DENIED_MARKER = "mirage:args_denied:"


def _cmd_basename(cmd: str) -> str:
    cleaned = str(cmd or "").strip().strip("\"'").rstrip("/\\")
    if not cleaned:
        return ""
    base = re.split(r"[/\\]", cleaned)[-1].lower().rstrip(" .")
    if base.endswith(".exe"):
        base = base[:-4].rstrip(" .")
    return base


def _argv_strings(argv: Any) -> list[str] | None:
    """Coerce an argv sequence to plain strings, or None if malformed.

    Only str/bytes/PathLike elements are accepted; anything else (or a
    bare string where a sequence belongs) is malformed and fails closed
    in the caller instead of invoking arbitrary ``__str__`` hooks.
    """
    if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
        return None
    out: list[str] = []
    for item in argv:
        if isinstance(item, str):
            out.append(str.__str__(item))
        elif isinstance(item, bytes):
            out.append(item.decode("utf-8", errors="replace"))
        elif isinstance(item, os.PathLike):
            converted = os.fspath(item)
            out.append(converted.decode("utf-8", errors="replace")
                       if isinstance(converted, bytes) else str.__str__(converted))
        else:
            return None
    return out


def _tokenize_command(text: str) -> list[str]:
    """Split a command line into tokens for argument classification only.

    ``posix=False`` keeps Windows paths intact; surrounding quotes are
    stripped per token so ``-c "core.sshCommand=evil"`` is still seen.
    This never reconstructs a command to run -- it only classifies.
    """
    import shlex

    try:
        raw = shlex.split(text, posix=False)
    except ValueError:
        raw = text.split()
    tokens = []
    for tok in raw:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("\"", "'"):
            tok = tok[1:-1]
        else:
            tok = re.sub(r"([\"'])(.*?)\1", r"\2", tok)
        tokens.append(tok)
    return tokens


# Argument patterns that turn an allowed binary into arbitrary code
# execution / config injection / file access beyond its nominal
# capability.  An allowed process is still an unmonitored child (the
# runner downgrades evidence completeness for it); these patterns are
# the escalation neighbours that must be denied even when the
# executable itself is policy-allowed, e.g. ``git -c
# core.sshCommand=evil clone ...`` riding a bare ``git`` allow entry.
_GIT_DANGEROUS = (
    "-c", "--config", "--config-env", "--exec-path", "--git-dir",
    "--work-tree", "-C", "--upload-pack", "--receive-pack", "--exec",
    "--template", "--separate-git-dir", "--open-files-in-pager",
    "--ext-diff", "--textconv", "--output",
)
_GIT_DANGEROUS_SUBCOMMANDS = frozenset({
    "config", "credential", "daemon", "submodule", "bisect",
})
_GIT_CONFIG_KEY_RE = re.compile(
    r"(?:core\.(?:sshcommand|fsmonitor|pager|hookspath|askpass|gitproxy|"
    r"attributesfile|excludesfile)|credential\.|protocol\.ext|include\.|"
    r"alias\.|diff\.[^=]*\.(?:command|textconv)|merge\.[^=]*\.driver|"
    r"filter\.[^=]*\.(?:clean|smudge|process)|pager\.|interactive\.diffFilter)",
    re.I,
)


def classify_process_args(executable: Any, argv: Any) -> str | None:
    """Return a denial reason token for dangerous argv, else None.

    ``argv`` includes argv[0].  Checks argv[0]/executable identity
    (``Popen(["git", ...], executable="/bin/echo")`` and multicall
    argv[0] spoofs) plus per-binary code-exec/config-injection
    argument neighbours.  Malformed argv fails closed.
    """
    exe = _decode_token(executable) if isinstance(executable, (str, bytes)) else ""
    if isinstance(executable, os.PathLike):
        converted = os.fspath(executable)
        exe = converted.decode("utf-8", errors="replace") if isinstance(converted, bytes) else str(converted)
    args = _argv_strings(argv)
    if args is None or not args or not args[0].strip():
        return "argv_malformed"
    if any("\x00" in a for a in args):
        return "argv_malformed"
    exe_base = _cmd_basename(exe)
    argv0 = args[0].strip()
    argv0_base = _cmd_basename(argv0)
    if exe and argv0_base != exe_base:
        return "argv0_mismatch"
    if exe and ("/" in argv0 or "\\" in argv0) and "/" not in exe and "\\" not in exe:
        # argv[0] is a path but the executable is a bare PATH lookup:
        # the program will see a different identity than policy checked.
        return "argv0_mismatch"
    if exe and ("/" in argv0 or "\\" in argv0) and ("/" in exe or "\\" in exe):
        if os.path.normcase(os.path.normpath(argv0)) != os.path.normcase(os.path.normpath(exe)):
            return "argv0_mismatch"
    rest = args[1:]
    lowered = [a.lower() for a in rest]

    def _has(*names: str) -> bool:
        # Long options are case-insensitive here; short options are
        # not (curl -K config vs -k insecure, git -C vs -c).
        for arg, low in zip(rest, lowered):
            for name in names:
                if name.startswith("--"):
                    if low == name or low.startswith(name + "="):
                        return True
                elif arg == name or arg.startswith(name + "="):
                    return True
        return False

    def _has_attached(short: str) -> bool:
        # e.g. git -ccore.sshCommand=evil, curl -Kconfig, ssh -Fconfig
        return any(a.startswith(short) and len(a) > len(short) and not a.startswith("--")
                   for a in rest)

    def _has_combined_short(*flags: str) -> bool:
        # e.g. curl -sK/tmp/cfg, curl -so/tmp/out, curl -sO
        for a in rest:
            if not a.startswith("-") or a.startswith("--") or len(a) < 2:
                continue
            body = a[1:]
            for idx, ch in enumerate(body):
                if not ch.isalnum():
                    break
                if ch in flags and (idx > 0 or idx + 1 < len(body)):
                    return True
        return False

    base = exe_base or argv0_base
    if base == "git" or base.startswith("git-"):
        for arg in rest:
            low = arg.lower()
            if low.startswith("ext::") or "::" in low.split("://")[0] and low.endswith("::"):
                return "git_transport"
            if _GIT_CONFIG_KEY_RE.search(arg):
                return "git_config"
        # Global options (-c/-C/--git-dir/...) only take effect before
        # the subcommand; ``git commit -c HEAD`` / ``git log -c`` are
        # ordinary subcommand flags and stay allowed.  Clone/fetch
        # transport and config options are dangerous after it too.
        sub_idx = next((i for i, a in enumerate(lowered)
                        if a == "--" or not a.startswith("-")), len(lowered))
        global_args = lowered[:sub_idx]
        subcommand = lowered[sub_idx] if sub_idx < len(lowered) else ""
        if any((a == name or a.startswith(name + "=")) if not name.startswith("--")
               else (a.lower() == name or a.lower().startswith(name + "="))
               for a in rest[:sub_idx] for name in _GIT_DANGEROUS) \
                or any(a.startswith(("-c", "-C")) and len(a) > 2
                       for a in rest[:sub_idx]):
            return "git_config"
        if _has("--upload-pack", "--receive-pack", "--exec", "--config",
                "--template", "--separate-git-dir", "--open-files-in-pager",
                "--ext-diff", "--textconv", "--output"):
            return "git_config"
        if subcommand in ("clone", "fetch", "pull") and (
                _has("-u") or _has_attached("-u")):
            return "git_config"
        if subcommand in _GIT_DANGEROUS_SUBCOMMANDS:
            return "git_subcommand"
        if _has("--recurse-submodules", "--recursive") and "clone" in lowered:
            return "git_subcommand"
    elif base in ("curl", "curl.exe"):
        if _has("-K", "--config", "-o", "--output", "-O", "--remote-name",
                "--remote-name-all", "-T", "--upload-file", "--trace",
                "--trace-ascii", "--dump-header", "-D", "--cookie-jar",
                "--netrc-file", "--libcurl", "--engine", "--cert", "--key",
                "--cacert", "--capath", "--crlfile", "--pinnedpubkey") \
                or _has_attached("-K") or _has_attached("-o") \
                or _has_combined_short("K", "o", "O", "T", "D"):
            return "curl_file_access"
        if any(a.startswith("@") or a.lower().startswith("file:") for a in rest):
            return "curl_file_access"
        if any(a in ("-d", "--data", "--data-binary", "--data-raw", "-F", "--form")
               and i + 1 < len(rest) and rest[i + 1].startswith("@")
               for i, a in enumerate(lowered)):
            return "curl_file_access"
    elif base == "wget":
        if _has("-e", "--execute", "--config", "-O", "--output-document",
                "-i", "--input-file", "--post-file", "--body-file",
                "--use-askpass", "--ca-certificate", "--certificate",
                "--private-key") or _has_attached("-e") or _has_attached("-O"):
            return "wget_file_access"
    elif base in ("ssh", "scp", "sftp"):
        if _has("-F", "-S", "-W", "-L", "-R", "-D") or _has_attached("-F") or _has_attached("-S"):
            return "ssh_config"
        for i, arg in enumerate(lowered):
            value = arg[2:] if arg.startswith("-o") and len(arg) > 2 else (
                rest[i + 1] if arg == "-o" and i + 1 < len(rest) else "")
            if re.match(r"(?i)(proxycommand|localcommand|permitlocalcommand|"
                        r"proxyjump|knownhostscommand)=", value):
                return "ssh_config"
    elif base == "rsync":
        if _has("-e", "--rsh", "--rsync-path", "--daemon", "--config",
                "--files-from", "--out-format") or _has_attached("-e"):
            return "rsync_exec"
    elif base in ("tar", "gtar", "bsdtar"):
        if _has("--checkpoint-action", "--to-command", "-I",
                "--use-compress-program", "--rsh-command", "-F",
                "--info-script", "--new-volume-script", "--transform") \
                or _has_attached("-I"):
            return "tar_exec"
    elif base in ("find", "gfind"):
        if _has("-exec", "-execdir", "-ok", "--ok", "-okdir", "-delete",
                "-fprint", "-fprintf", "-fls"):
            return "find_exec"
    elif base in ("zip", "unzip", "7z", "7za"):
        if _has("-TT", "--test-command", "-T") and base == "zip":
            return "zip_exec"
    # Generic exec/config neighbours for any other allowed binary.
    if _has("--upload-pack", "--receive-pack", "--rsh", "--exec-path"):
        return "exec_option"
    return None


def _process_exe_and_argv(event_name: str, args: tuple[Any, ...]):
    """Extract (executable, argv-or-None, list_form) from audit args.

    Handles the real CPython audit shapes -- Popen(executable, argv,
    cwd, env), posix_spawn(path, argv, env), exec(path, argv, env),
    spawn(mode, path, argv, env), CreateProcess(app, cmdline, ...) --
    plus the legacy single-string / single-list shapes used in tests
    and container events.  ``argv`` is None when only a command string
    was available and it could not be tokenized into an argv.
    """
    if not isinstance(args, tuple) or not args:
        return "", None, False
    first = args[0]
    if event_name == "_winapi.CreateProcess":
        app = _decode_token(first) if isinstance(first, (str, bytes)) and first else ""
        cmd_line = _decode_token(args[1]) if len(args) > 1 and isinstance(args[1], (str, bytes)) and args[1] else ""
        tokens = _tokenize_command(cmd_line) if cmd_line.strip() else []
        exe = app or (tokens[0] if tokens else "")
        return exe, (tokens or None), False
    if event_name == "os.spawn" and len(args) >= 3:
        path = args[1]
        exe = _decode_token(path) if isinstance(path, (str, bytes)) else ""
        return exe, _argv_strings(args[2]), False
    if event_name in ("subprocess.Popen", "os.posix_spawn", "os.posix_spawnp",
                      "os.exec", "_posixsubprocess.fork_exec") and len(args) >= 2:
        second = args[1]
        if isinstance(second, (list, tuple)):
            argv = _argv_strings(second)
            exe = _decode_token(first) if isinstance(first, (str, bytes)) and first else (
                argv[0] if argv else "")
            return exe, argv, False
        if isinstance(second, (str, bytes)) and (first is None or isinstance(first, (str, bytes))):
            # Legacy Popen(None, '"path" args...') command-string shape.
            tokens = _tokenize_command(_decode_token(second))
            exe = _decode_token(first) if isinstance(first, (str, bytes)) and first else (
                _extract_first_cmdline_token(_decode_token(second))[0])
            return exe, (tokens or None), False
    if isinstance(first, (list, tuple)):
        argv = _argv_strings(first)
        return (argv[0] if argv else ""), argv, True
    if isinstance(first, (str, bytes)):
        text = _decode_token(first)
        exe, _has_more = _extract_first_cmdline_token(text)
        tokens = _tokenize_command(text) if text.strip() else []
        # A quoted spaced path tokenizes to the path only when quoted;
        # if tokenization split it, classification argv is unreliable,
        # so fall back to [exe] plus the raw remainder tokens.
        if tokens and exe and _cmd_basename(tokens[0]) != _cmd_basename(exe):
            tokens = [exe] + tokens[1:]
        return exe, (tokens or None), False
    return "", None, False


def format_process_event(event_name: str, args: tuple[Any, ...], secrets: Iterable[str] = ()) -> str:
    """Format a PROCESS_EVENTS target keeping only the command/executable and redacting all arguments.

    Preserves the `event_name: (<cmd_or_list>,)` tuple shape expected by core.policy._extract_command.
    Dangerous argument neighbours / argv[0]-executable mismatches are
    encoded as a trailing ``mirage:args_denied:<reason>`` marker (the
    arguments themselves stay redacted) so policy -- in the child and
    again in the supervisor -- can deny the spawn instead of seeing
    only an allowed executable name.
    """
    sanitized_args: tuple[Any, ...] = ()
    if isinstance(args, tuple) and args:
        exe, argv, list_form = _process_exe_and_argv(event_name, args)
        if not exe and argv is None:
            # Preserve historical shapes for empty/malformed inputs.
            first = args[0]
            if isinstance(first, (str, bytes)) and not _decode_token(first).strip():
                sanitized_args = ("",)
            elif isinstance(first, (list, tuple)) and first and not isinstance(first[0], (str, bytes)):
                sanitized_args = (REDACTED,)
            elif event_name == "_winapi.CreateProcess":
                sanitized_args = (REDACTED,)
            else:
                sanitized_args = (REDACTED,) if not isinstance(first, (str, bytes)) else ("",)
            return redact_text(f"{event_name}: {sanitized_args!r}"[:300], secrets)
        reason = classify_process_args(exe, argv) if argv is not None else "argv_malformed"
        if list_form:
            cmd = argv[0] if argv else exe
            items = [cmd, REDACTED] if argv and len(argv) > 1 else [cmd]
            if reason:
                if len(items) == 1:
                    items.append(REDACTED)
                items.append(f"{ARGS_DENIED_MARKER}{reason}")
            sanitized_args = (items,)
        else:
            cmd = exe
            if reason:
                # Keep the marker inside the 300-char bound below.
                cmd = cmd[:180]
                sanitized_args = (f"{cmd} {REDACTED} {ARGS_DENIED_MARKER}{reason}",)
            else:
                # Always append the marker, even with no arguments: policy
                # strips exactly one trailing marker, so an executable whose
                # name itself ends in " [REDACTED]" cannot spoof a bare
                # allowed command (it round-trips with a double marker).
                sanitized_args = (f"{cmd} {REDACTED}",)
    return redact_text(f"{event_name}: {sanitized_args!r}"[:300], secrets)
