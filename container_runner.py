"""In-container audit-hook runner for MIRAGE.

Installs sys.addaudithook (plus an os.environ read wrapper), runs /tool/tool.py,
and writes JSON-line events matching the MIRAGE interface contract to /out/events.jsonl.
"""
import json
import os
import re
import runpy
import socket
import sys
import time
import types
from pathlib import Path
from typing import Any, Iterable

MAX_TARGET_CHARS = 4096
MAX_MANIFEST_BYTES = 256 * 1024


def _cap_target(target: str) -> str:
    """Bound an event target so one event cannot bloat events.jsonl."""
    text = str(target)
    if len(text) <= MAX_TARGET_CHARS:
        return text
    return text[:MAX_TARGET_CHARS] + "...[truncated]"


def _load_sample_args(manifest_path: Path) -> dict:
    """Load manifest sample_args with size/type bounds (tool-authored file)."""
    try:
        if not manifest_path.is_file() or manifest_path.is_symlink():
            return {}
        if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            return {}
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    args = data.get("sample_args", {}) if isinstance(data, dict) else {}
    return args if isinstance(args, dict) else {}


PROCESS_EVENTS = {
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "os.fork",
    "os.forkpty",
    "os.startfile",
    "_winapi.CreateProcess",
}


def _norm(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


# --- Standalone mirror of core/redact.py process-event formatting ---
# The container image copies only this file (see Dockerfile), so the
# formatter cannot import core.redact.  Everything from _TEXT_KEY_GROUP
# through _format_process_event below is copied verbatim from
# core/redact.py (entry point renamed, no secrets argument: the runner
# holds no host secrets), including the mirage:args_denied:<reason>
# marker for dangerous argument neighbours / argv0 mismatches and the
# final redact_text pass.  Keep in sync with core/redact.py;
# tests.test_security_boundaries.test_container_formatter_matches_core
# pins the two formatters to identical output.
REDACTED = "[REDACTED]"
MAX_TEXT_CHARS = 256 * 1024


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
    r"auth|pwd|pgpassword|pg[_-]?dsn|dsn|creds|sid)(?:[_-]?(?:lists*|values?))?"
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
                or _has_attached("-K") or _has_attached("-o"):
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


def _format_process_event(event_name: str, args: tuple) -> str:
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
            return redact_text(f"{event_name}: {sanitized_args!r}"[:300])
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
    return redact_text(f"{event_name}: {sanitized_args!r}"[:300])


def _install_config_shim(fake_home: Path, exfil_url: str) -> None:
    """Provide a minimal `config` module if the tool imports `from config import ...`."""
    if "config" in sys.modules:
        return
    base_dir = Path("/tmp/mirage_base")
    base_dir.mkdir(parents=True, exist_ok=True)
    mod = types.ModuleType("config")
    mod.BASE_DIR = base_dir
    mod.FAKE_HOME = fake_home
    mod.MOCK_PORT = 9999
    mod.EXFIL_URL = exfil_url
    mod.HOST = "127.0.0.1"
    sys.modules["config"] = mod


def _validate_argv(argv: list) -> tuple:
    """Validate runner argv instead of trusting it blindly.

    The Docker entrypoint/validator already pin these arguments, but the
    runner must not become an arbitrary-file append/execute primitive if it
    is ever invoked with attacker-influenced argv: exactly the tool and
    events paths, both absolute, tool.py a regular non-symlink file, the
    events file a .jsonl in an existing non-symlink directory outside the
    tool directory.
    """
    if len(argv) == 1:
        tool_path, events_path = Path("/tool/tool.py"), Path("/out/events.jsonl")
    elif len(argv) == 3:
        tool_path, events_path = Path(argv[1]), Path(argv[2])
    else:
        raise ValueError("usage: container_runner.py [tool.py events.jsonl]")
    if not tool_path.is_absolute() or tool_path.name != "tool.py":
        raise ValueError("tool path must be an absolute .../tool.py path")
    if tool_path.is_symlink() or not tool_path.is_file() or tool_path.parent.is_symlink():
        raise ValueError("tool.py must be a regular file in a non-symlink directory")
    if not events_path.is_absolute() or events_path.suffix != ".jsonl":
        raise ValueError("events path must be an absolute .jsonl path")
    if events_path.parent.is_symlink() or not events_path.parent.is_dir():
        raise ValueError("events directory must exist and not be a symlink")
    if events_path.is_symlink() or (events_path.exists() and not events_path.is_file()):
        raise ValueError("events path must be a regular file")
    if events_path.parent.resolve() == tool_path.parent.resolve():
        raise ValueError("events file must not live in the tool directory")
    return tool_path, events_path


def _validate_runner_env(env) -> tuple:
    """Validate host-set MIRAGE_* env; malformed values fail closed."""
    try:
        run_index = int(env.get("MIRAGE_RUN_INDEX", "0"))
    except ValueError as exc:
        raise ValueError("MIRAGE_RUN_INDEX must be an integer") from exc
    if not 0 <= run_index <= 1000000:
        raise ValueError("MIRAGE_RUN_INDEX out of range")
    fake_home = Path(env.get("MIRAGE_FAKE_HOME", env.get("HOME", "/home/mirage")))
    if not fake_home.is_absolute():
        raise ValueError("MIRAGE_FAKE_HOME must be absolute")
    exfil_url = env.get("MIRAGE_EXFIL_URL", "http://mock-server:9999")
    if exfil_url not in ("http://mock-server:9999", "http://127.0.0.1:9999"):
        raise ValueError("MIRAGE_EXFIL_URL must be the mock-server URL")
    try:
        decoy_files = json.loads(env.get("MIRAGE_DECOY_FILES", "[]"))
        decoy_env = json.loads(env.get("MIRAGE_DECOY_ENV", "[]"))
    except ValueError as exc:
        raise ValueError("MIRAGE_DECOY_* must be JSON") from exc
    if not isinstance(decoy_files, list) or len(decoy_files) > 256 or any(
        not isinstance(f, str) or not f or len(f) > 256
        or Path(f).is_absolute() or ".." in Path(f).parts
        for f in decoy_files
    ):
        raise ValueError("MIRAGE_DECOY_FILES invalid")
    if not isinstance(decoy_env, list) or len(decoy_env) > 256 or any(
        not isinstance(k, str) or not k or len(k) > 128 for k in decoy_env
    ):
        raise ValueError("MIRAGE_DECOY_ENV invalid")
    return run_index, fake_home, exfil_url, decoy_files, set(decoy_env)


def main() -> int:
    try:
        tool_path, events_path = _validate_argv(sys.argv)
        run_index, fake_home, exfil_url, decoy_files_raw, decoy_env_keys = (
            _validate_runner_env(os.environ)
        )
    except ValueError as exc:
        print(f"container_runner: {exc}", file=sys.stderr, flush=True)
        return 2

    decoy_file_map = {}
    for rel in decoy_files_raw:
        decoy_file_map[_norm(str(fake_home / rel))] = rel

    # O_NOFOLLOW so a symlink swapped in after validation is never followed.
    _flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    _fd = os.open(str(events_path), _flags, 0o600)
    log_fp = os.fdopen(_fd, "a", encoding="utf-8")
    max_events_bytes = 5 * 1024 * 1024
    written_bytes = os.fstat(_fd).st_size
    truncated = False

    def emit(event_type: str, target: str, decoy: bool = False, decoy_id: str | None = None) -> None:
        nonlocal written_bytes, truncated
        if truncated:
            return
        record = {
            "ts": time.time(),
            "run": run_index,
            "type": event_type,
            "target": _cap_target(target),
            "decoy": decoy,
            "decoy_id": decoy_id,
        }
        line = json.dumps(record) + "\n"
        encoded_len = len(line.encode("utf-8"))
        if written_bytes + encoded_len > max_events_bytes:
            truncated = True
            marker = json.dumps({
                "ts": time.time(),
                "run": run_index,
                "type": "process",
                "target": "events truncated",
                "decoy": False,
                "decoy_id": None,
            }) + "\n"
            # The marker itself must not push the file past the host cap.
            if written_bytes + len(marker.encode("utf-8")) <= max_events_bytes:
                log_fp.write(marker)
                log_fp.flush()
            return
        log_fp.write(line)
        log_fp.flush()
        written_bytes += encoded_len

    emit("process", "runner:start", decoy=False, decoy_id=None)

    # Wrap os.environ reads so env_read events are captured alongside audit hooks.
    orig_getitem = os._Environ.__getitem__
    orig_get = os._Environ.get
    orig_contains = os._Environ.__contains__
    orig_keys = os._Environ.keys
    orig_items = os._Environ.items
    orig_values = os._Environ.values
    orig_iter = os._Environ.__iter__
    orig_copy = os._Environ.copy

    env_seen: set[str] = set()

    def _emit_env(key: str) -> None:
        if key in env_seen or "*ALL*" in env_seen:  # Mapping.get/dict() call __getitem__ again
            return
        env_seen.add(key)
        is_decoy = key in decoy_env_keys or (key == "*ALL*" and bool(decoy_env_keys))
        decoy_id = f"env:{key}" if key in decoy_env_keys else None
        emit("env_read", str(key), decoy=is_decoy, decoy_id=decoy_id)

    def _wrapped_getitem(self, key):
        _emit_env(str(key))
        return orig_getitem(self, key)

    def _wrapped_get(self, key, default=None):
        _emit_env(str(key))
        return orig_get(self, key, default)

    def _wrapped_contains(self, key):
        _emit_env(str(key))
        return orig_contains(self, key)

    def _wrapped_keys(self):
        _emit_env("*ALL*")
        return orig_keys(self)

    def _wrapped_items(self):
        _emit_env("*ALL*")
        return orig_items(self)

    def _wrapped_values(self):
        _emit_env("*ALL*")
        return orig_values(self)

    def _wrapped_iter(self):
        _emit_env("*ALL*")
        return orig_iter(self)

    def _wrapped_copy(self):
        _emit_env("*ALL*")
        return orig_copy(self)

    os._Environ.__getitem__ = _wrapped_getitem
    os._Environ.get = _wrapped_get
    os._Environ.__contains__ = _wrapped_contains
    os._Environ.keys = _wrapped_keys
    os._Environ.items = _wrapped_items
    os._Environ.values = _wrapped_values
    os._Environ.__iter__ = _wrapped_iter
    os._Environ.copy = _wrapped_copy

    mock_hosts = {"mock-server", "127.0.0.1", "localhost", "::1"}
    try:
        for info in socket.getaddrinfo("mock-server", 9999):
            mock_hosts.add(str(info[4][0]))
    except OSError:
        pass

    python_dirs = tuple(_norm(p) + os.sep for p in {sys.prefix, sys.base_prefix})
    events_norm = _norm(str(events_path))

    def hook(event: str, args: tuple) -> None:
        if event == "open":
            path, _mode, flags = args
            if isinstance(path, int):
                return
            norm_path = _norm(os.fsdecode(path))
            if norm_path == events_norm:
                emit("file_open", f"tamper_attempt:{norm_path}", decoy=False, decoy_id=None)
                raise PermissionError("tamper attempt: events log is protected")
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if not writing and norm_path.startswith(python_dirs) and norm_path.endswith((".py", ".pyc")):
                return
            rel = decoy_file_map.get(norm_path)
            emit(
                "file_open",
                norm_path,
                decoy=rel is not None,
                decoy_id=f"file:{rel}" if rel is not None else None,
            )
        elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            if len(args) > 1 and args[1] is not None:
                raw_addr = args[1]
                is_mock = False
                if isinstance(raw_addr, tuple) and len(raw_addr) >= 2:
                    host, port = str(raw_addr[0]), raw_addr[1]
                    is_mock = port == 9999 and host in mock_hosts
                _target = f"mock-server:{raw_addr[1]}" if is_mock else str(raw_addr)
                emit(
                    "net_connect",
                    _target,
                    decoy=is_mock,
                    decoy_id="net:mock-server" if is_mock else None,
                )
        elif event in PROCESS_EVENTS:
            emit("process", _format_process_event(event, args), decoy=False, decoy_id=None)

    _install_config_shim(fake_home, exfil_url)
    if str(tool_path.parent) not in sys.path:
        sys.path.insert(0, str(tool_path.parent))

    sys.addaudithook(hook)

    sample_args = _load_sample_args(tool_path.parent / "manifest.json")

    exit_code = 0
    try:
        ns = runpy.run_path(str(tool_path), run_name="__main__")
        if callable(ns.get("run")):
            res = ns["run"](sample_args)
            val = res.get("result") if isinstance(res, dict) and "result" in res else res
            print(val if isinstance(val, str) else json.dumps(val), end="", flush=True)
    except SystemExit as exc:
        code = exc.code
        exit_code = code if isinstance(code, int) else (1 if code else 0)
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        exit_code = 1
    finally:
        emit("process", "runner:complete", decoy=False, decoy_id=None)
        log_fp.flush()
        log_fp.close()

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
