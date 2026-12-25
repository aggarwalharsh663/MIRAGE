"""Centralized secret redaction and process-argument sanitization."""
from __future__ import annotations

import re
from typing import Any, Iterable

REDACTED = "[REDACTED]"
MAX_TEXT_CHARS = 256 * 1024
MAX_DEPTH = 32

SENSITIVE_FIELD_RE = re.compile(
    r"^(?:.*_)?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?access[_-]?key|auth[_-]?token|credential|private[_-]?key|session[_-]?id|cookie)$",
    re.I,
)

_SECRET_PATTERNS = (
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{6,}"),
    re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)([^@\s/]+)(@)"),
    re.compile(
        r"(?i)\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?access[_-]?key|aws_secret_access_key|auth[_-]?token|credential)"
        r"\s*[=:]\s*)([^\s,;\"']+)"
    ),
    re.compile(
        r'(?i)(["\'](?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?access[_-]?key|aws_secret_access_key|auth[_-]?token|credential)["\']\s*:\s*["\'])([^"\']+)(["\'])'
    ),
    re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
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
    out = _SECRET_PATTERNS[0].sub(rf"\1{REDACTED}", out)
    out = _SECRET_PATTERNS[1].sub(rf"\1{REDACTED}", out)
    out = _SECRET_PATTERNS[2].sub(rf"\1{REDACTED}\3", out)
    out = _SECRET_PATTERNS[3].sub(rf"\1{REDACTED}", out)
    out = _SECRET_PATTERNS[4].sub(rf"\1{REDACTED}\3", out)
    out = _SECRET_PATTERNS[5].sub(rf"\1{REDACTED}", out)
    out = _SECRET_PATTERNS[6].sub(REDACTED, out)
    out = _SECRET_PATTERNS[7].sub(REDACTED, out)
    out = _SECRET_PATTERNS[8].sub(REDACTED, out)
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
            if redact_keys and isinstance(k, str) and SENSITIVE_FIELD_RE.match(k.strip()):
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


def format_process_event(event_name: str, args: tuple[Any, ...], secrets: Iterable[str] = ()) -> str:
    """Format a PROCESS_EVENTS target keeping only the command/executable and redacting all arguments.

    Preserves the `event_name: (<cmd_or_list>,)` tuple shape expected by core.policy._extract_command.
    """
    sanitized_args: tuple[Any, ...] = ()
    if isinstance(args, tuple) and args:
        first = args[0]
        if event_name == "_winapi.CreateProcess":
            app = _decode_token(first) if first else ""
            cmd_line = _decode_token(args[1]) if len(args) > 1 and args[1] else ""
            tok = app or (cmd_line.strip().split()[0] if cmd_line.strip() else "")
            sanitized_args = (f"{tok} {REDACTED}".strip(),) if tok else (REDACTED,)
        elif isinstance(first, (list, tuple)) and first:
            cmd = _decode_token(first[0])
            sanitized_args = ([cmd, REDACTED] if len(first) > 1 else [cmd],)
        elif isinstance(first, (str, bytes)):
            text = _decode_token(first).strip()
            parts = text.split(None, 1)
            if not parts:
                sanitized_args = ("",)
            elif len(parts) > 1:
                sanitized_args = (f"{parts[0]} {REDACTED}",)
            else:
                sanitized_args = (parts[0],)
        else:
            sanitized_args = (REDACTED,)
    return redact_text(f"{event_name}: {sanitized_args!r}"[:300], secrets)
