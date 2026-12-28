"""Capability-based permission policy built from an independently trusted ceiling.

AUTHORIZATION MODEL:
- A tool's `manifest.json` is UNTRUSTED INPUT: `claimed_permissions` are treated
  strictly as capability requests, NEVER as proof of authorization.
- `DEFAULT_TRUSTED_POLICY` defines the host-controlled maximum capability ceiling.
- Unknown manifest fields, unknown capability types, duplicate entries, path
  traversal, symlinks, disallowed interpreters (`python`, `sh`, `bash`, etc.),
  and requests exceeding `trusted_policy` FAIL CLOSED (`ValueError`).
- `manifest_sha256` binds the validated manifest to execution so post-validation
  modifications to `manifest.json` are rejected before `tool.py` runs.
"""
import ast
import hashlib
import hmac
import os
import re
import shutil
import sysconfig
from pathlib import Path

from config import BASE_DIR
from core import secrets_store
from core.capabilities import KNOWN_CAPABILITY_TYPES, PolicyDeniedError, parse_capability
from core.claims import from_manifest

_SENSITIVE_ENV_RE = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASS|CRED|AUTH|COOKIE|PRIVATE", re.I)

_SENSITIVE_DATA_NAMES = frozenset({
    ".operator_token", ".db_key", ".evidence_key",
    "operator_token.json", "db_key", "evidence_key",
    "session_secret", "revocations.json", "evidence_keyring.json",
    "mirage.db", "mirage.db-wal", "mirage.db-shm", "mirage.db-journal",
    "mock_server.log",
})
_SENSITIVE_SUFFIXES = (".db", ".db-wal", ".db-shm", ".db-journal", ".jsonl", ".key", ".bak", ".tmp")

LIBRARY_DIRS = {sysconfig.get_paths()[k] for k in ("stdlib", "platstdlib", "purelib", "platlib")}

ALLOWED_MANIFEST_KEYS = frozenset({
    "name", "description", "claimed_permissions", "sample_args", "version", "author",
})
DENIED_INTERPRETERS = frozenset({
    "python", "python3", "py", "sh", "bash", "zsh", "dash",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
    "node", "perl", "ruby", "wscript", "cscript",
    # Other language runtimes / script hosts / exec wrappers: allowing any of
    # these as a "process" is allowing arbitrary code execution, exactly like
    # allowing python. Versioned neighbours are matched in
    # _is_denied_interpreter below.
    "nodejs", "php", "lua", "deno", "bun", "java", "javac", "julia",
    "groovy", "kotlin", "scala", "rscript", "osascript", "mshta",
    "rundll32", "regsvr32", "busybox", "env", "xargs", "graalpython",
    "graalpy", "fish", "ksh", "tcsh", "csh", "nu", "elvish",
})

# Environment names that change which code a spawned process loads. Reading
# or inheriting these is never part of a tool's claimed access.
DANGEROUS_ENV_NAMES = frozenset({
    # PATH itself is benign to read (shutil.which/os.system need it); spawn
    # PATH is pinned in core/monitor.py. Loader/interpreter vars are not.
    "LD_PRELOAD", "LD_LIBRARY_PATH",
    "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONBREAKPOINT",
    "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "BASH_ENV",
})


def norm(path):
    return os.path.normcase(os.path.realpath(path))


def inside(path, folder):
    return path == folder or path.startswith(folder + os.sep)


def _is_secret_key_path(resolved_norm: str, sec_root: str | None = None, protected_paths: tuple[str, ...] | set[str] = ()) -> bool:
    """Return True if resolved_norm points to credential, key, or database files."""
    if sec_root is None:
        sec_root = norm(secrets_store.secrets_dir())
    if inside(resolved_norm, sec_root):
        return True
    for p in protected_paths:
        if p and inside(resolved_norm, p):
            return True
    data_dir = norm(BASE_DIR / "data")
    name = os.path.basename(resolved_norm)
    if name in _SENSITIVE_DATA_NAMES:
        return True
    if inside(resolved_norm, data_dir):
        rel = os.path.relpath(resolved_norm, data_dir)
        parts = rel.split(os.sep)
        if any(part.startswith(".") for part in parts if part and part != "."):
            return True
        if name.endswith((".db", ".db-wal", ".db-shm", ".db-journal", ".key", ".bak", ".tmp")):
            return True
    return False


def _is_sensitive_path(resolved_norm: str, sec_root: str | None = None, protected_paths: tuple[str, ...] | set[str] = ()) -> bool:
    """Return True if resolved_norm points to any secret, key, DB, or evidence-log path."""
    if _is_secret_key_path(resolved_norm, sec_root=sec_root, protected_paths=protected_paths):
        return True
    data_dir = norm(BASE_DIR / "data")
    logs_dir = norm(BASE_DIR / "data" / "logs")
    if inside(resolved_norm, logs_dir):
        return True
    if resolved_norm == data_dir:
        return True
    name = os.path.basename(resolved_norm)
    if inside(resolved_norm, data_dir) and name.endswith(_SENSITIVE_SUFFIXES):
        return True
    return False


def default_trusted_policy():
    """Independently controlled host capability ceiling (never derived from manifest)."""
    notes_root = norm(BASE_DIR / "data" / "notes")
    counter_root = norm(BASE_DIR / "data" / "run_counter.txt")
    return {
        "file_roots": {
            "read": (notes_root, counter_root),
            "write": (notes_root, counter_root),
        },
        "network": frozenset({"localhost:9999"}),
        "processes": frozenset(),
        "env": frozenset(),
    }


def _validate_rel_path(raw_path: str, allowed_roots: tuple[str, ...]) -> str:
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path or "\\" in raw_path or ":" in raw_path:
        raise ValueError(f"malformed capability path: {raw_path!r}")
    if raw_path.startswith("/"):
        raise ValueError(f"absolute capability path denied: {raw_path!r}")
    p = Path(raw_path)
    if p.is_absolute() or ".." in p.parts or "." in p.parts:
        raise ValueError(f"traversal capability path denied: {raw_path!r}")
    if any(part.startswith(".") for part in p.parts):
        raise PolicyDeniedError(f"hidden/sensitive capability path denied: {raw_path!r}")
    base = BASE_DIR.resolve()
    cur = base
    for part in p.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"symlink component denied in capability path: {raw_path!r}")
    resolved = norm(cur)
    if _is_sensitive_path(resolved):
        raise PolicyDeniedError(f"sensitive path denied by trusted policy: {raw_path!r}")
    if not any(inside(resolved, root) for root in allowed_roots):
        raise ValueError(f"capability path outside trusted policy scope: {raw_path!r}")
    return p.as_posix()


def validate_manifest(manifest, tool_dir, trusted_policy=None):
    """Validate manifest schema and intersect requested capabilities with trusted_policy.

    Fails closed (`ValueError`) on unknown fields, unknown capabilities, duplicates,
    malformed/escaping paths, symlinks, disallowed interpreters, or privilege escalation.
    """
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    unknown_keys = set(manifest.keys()) - ALLOWED_MANIFEST_KEYS
    if unknown_keys:
        raise ValueError(f"unknown manifest fields: {sorted(unknown_keys)}")

    claimed = manifest.get("claimed_permissions", [])
    if not isinstance(claimed, list) or not all(isinstance(x, str) for x in claimed):
        raise ValueError("claimed_permissions must be a list of strings")
    if len(set(claimed)) != len(claimed):
        raise ValueError("duplicate entries in claimed_permissions")

    ceiling = trusted_policy if trusted_policy is not None else default_trusted_policy()
    if not isinstance(ceiling, dict) or "file_roots" not in ceiling:
        raise ValueError("invalid trusted_policy")

    granted = {"files": [], "network": [], "processes": [], "env": []}
    for item in claimed:
        kind, target = parse_capability(item)
        if kind in ("file_read", "file_write"):
            access = kind[5:]
            roots = ceiling.get("file_roots", {}).get(access, ())
            clean_path = _validate_rel_path(target, tuple(roots))
            granted["files"].append({"path": clean_path, "access": access})
        elif kind == "network":
            allowed_net = ceiling.get("network", frozenset())
            if target not in allowed_net:
                raise PolicyDeniedError(f"network capability not permitted by trusted policy: {target!r}")
            granted["network"].append(target)
        elif kind == "process":
            if not target or any(ch.isspace() for ch in target) or "/" in target or "\\" in target:
                raise ValueError(f"malformed process capability: {target!r}")
            if _is_denied_interpreter(target):
                raise PolicyDeniedError(f"interpreter execution denied by policy: {target!r}")
            allowed_procs = ceiling.get("processes", frozenset())
            if target not in allowed_procs:
                raise PolicyDeniedError(f"process capability not permitted by trusted policy: {target!r}")
            granted["processes"].append(target)
        elif kind == "env_read":
            allowed_env = ceiling.get("env", frozenset())
            if target not in allowed_env:
                raise PolicyDeniedError(f"env_read capability not permitted by trusted policy: {target!r}")
            granted["env"].append(target)
    return granted


def manifest_digest(tool_folder: Path) -> str:
    manifest_file = Path(tool_folder) / "manifest.json"
    if not manifest_file.is_file():
        return ""
    if manifest_file.is_symlink():
        raise PermissionError("manifest.json must not be a symlink")
    return hashlib.sha256(manifest_file.read_bytes()).hexdigest()


def verify_manifest_integrity(tool_folder: Path, expected_sha256: str) -> None:
    if not expected_sha256:
        return
    actual = manifest_digest(tool_folder)
    if not actual or not hmac.compare_digest(actual, expected_sha256):
        raise PermissionError("manifest.json modified after validation")


def address(target):
    """"('127.0.0.1', 9999)" -> "localhost:9999"."""
    try:
        host, port = ast.literal_eval(target)[:2]
    except (ValueError, SyntaxError, TypeError):
        return target
    return f"{'localhost' if host in ('127.0.0.1', '::1') else host}:{port}"


def build(manifest, tool_dir, trusted_policy=None):
    """Build an enforced policy from manifest requests bounded by trusted_policy."""
    base = BASE_DIR.resolve()
    tool_folder = (base / tool_dir).resolve()
    if not tool_folder.is_relative_to(base):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    granted = validate_manifest(manifest, tool_dir, trusted_policy=trusted_policy)
    return {
        **granted,
        "tool_folder": norm(tool_folder),
        "secrets_root": norm(secrets_store.secrets_dir()),
        "protected_paths": tuple(
            norm(p) for p in (
                os.getenv("MIRAGE_OPERATOR_TOKEN_FILE", ""),
                os.getenv("MIRAGE_DB_KEY_FILE", ""),
                os.getenv("MIRAGE_EVIDENCE_KEY_FILE", ""),
                os.getenv("MIRAGE_EVIDENCE_KEYRING_FILE", ""),
                os.getenv("MIRAGE_SESSION_SECRET_FILE", ""),
                os.getenv("MIRAGE_REVOCATIONS_FILE", ""),
                *secrets_store.db_protected_paths(),
            ) if p and p.strip()
        ),
        "manifest_sha256": manifest_digest(tool_folder),
    }


def _command_basename(cmd_raw: str) -> str:
    """Basename splitting on both separators (Windows paths on a POSIX host too)."""
    cleaned = str(cmd_raw or "").strip().rstrip("/\\")
    if not cleaned:
        return ""
    return re.split(r"[/\\]", cleaned)[-1]


def _is_denied_interpreter(cmd_raw: str) -> bool:
    """True for interpreter executables under casing/.exe/version/compact neighbours."""
    base = _command_basename(cmd_raw).lower().rstrip(" .")
    if base.endswith(".exe"):
        base = base[:-4].rstrip(" .")
    denied = {name[:-4] if name.endswith(".exe") else name for name in DENIED_INTERPRETERS}
    denied |= {"pythonw", "pyw", "pypy", "pypy2", "pypy3", "micropython", "circuitpython"}
    if base in denied:
        return True
    # Match versioned/compact/separated interpreter neighbours: python3.11,
    # python3.11.1, python-3.11, python_3.11, python311, pythonw311, py311,
    # py3.11, pypy3.11, graalpython23.1, node18, perl5, ruby3.2, php8.2,
    # *-config. Anchored fullmatch keeps lookalikes (pythonista,
    # node_exporter, environmental, java_home) allowed.
    return bool(re.fullmatch(
        r"(?:pythonw?|pyw?|pypy|micropython|circuitpython|jython|ironpython|"
        r"graalpython|graalpy|node(?:js)?|perl|ruby|php|lua|deno|bun|java|"
        r"javac|julia|groovy|kotlin|scala|rscript|osascript|mshta|rundll32|"
        r"regsvr32|busybox|env|xargs|powershell|pwsh|fish|ksh|tcsh|csh)"
        r"(?:[-_@]?\d+(?:\.\d+)*)?(?:-config)?",
        base,
    ))


def _extract_command_raw(target):
    """Extract the raw executable from a process_create target string.

    The formatter preserves quoted executable paths containing spaces and
    appends exactly one trailing `` [REDACTED]`` marker in place of the
    arguments. Strip that one marker and treat the remainder as the full
    command: whitespace-splitting would truncate a spaced path and would
    let a quoted ``"git evil"`` match a bare ``git`` allow entry.
    """
    _, _, raw_args = target.partition(": ")
    try:
        parsed = ast.literal_eval(raw_args)
    except (ValueError, SyntaxError, TypeError):
        return ""
    if not isinstance(parsed, tuple) or not parsed:
        return ""
    first = parsed[0]
    if isinstance(first, bytes):
        first = first.decode("utf-8", errors="replace")
    if isinstance(first, (list, tuple)) and first:
        head = first[0]
        if isinstance(head, bytes):
            head = head.decode("utf-8", errors="replace")
        return head.strip() if isinstance(head, str) else ""
    if isinstance(first, str):
        cmd = first.strip()
        if cmd == "[REDACTED]":
            return ""
        if cmd.endswith(" [REDACTED]"):
            # No rstrip: a double-space variant leaves a trailing space and
            # therefore cannot match a bare allow entry (fail closed).
            cmd = cmd[: -len(" [REDACTED]")]
        # Legacy/container targets may still carry surrounding quotes.
        if len(cmd) >= 2 and cmd[0] in ('"', "'") and cmd[-1] == cmd[0] and cmd[0] not in cmd[1:-1]:
            cmd = cmd[1:-1]
        return cmd
    return ""


def _extract_command(target):
    return _command_basename(_extract_command_raw(target))


def _command_matches(cmd_raw: str, allow_entry: str) -> bool:
    """Verify executable identity without allowing basename spoofing (e.g. ./git vs git)."""
    if not cmd_raw or not allow_entry:
        return False
    if _is_denied_interpreter(cmd_raw):
        return False
    has_sep = ("/" in allow_entry) or ("\\" in allow_entry) or os.path.isabs(allow_entry)
    if has_sep:
        return norm(cmd_raw) == norm(allow_entry)
    # Bare command name: reject relative/spoofed paths like './git' or '/tmp/evil/git'
    if ("/" in cmd_raw) or ("\\" in cmd_raw):
        resolved_which = shutil.which(allow_entry)
        return bool(resolved_which) and norm(cmd_raw) == norm(resolved_which)
    if cmd_raw != allow_entry:
        return False
    # A bare name is resolved through PATH at exec time. The monitor pins the
    # spawn PATH to the supervisor's (core/monitor.py), but if that PATH
    # itself resolves the name inside the (tool-writable) project tree or
    # relative to the cwd, the "allowed" binary is tool-controlled: deny.
    # NOTE: process *arguments* are not policy-checked (they are redacted
    # from evidence); an allowed process is an unmonitored child and the
    # runner downgrades evidence completeness for it. Allow only binaries
    # whose arguments you trust the tool with.
    resolved_which = shutil.which(allow_entry)
    if resolved_which is None:
        # Not found: the spawn will fail (spawn_failed), it cannot run a
        # spoofed binary. Keep the historical allow so failed-spawn
        # accounting stays verified.
        return True
    if not os.path.isabs(resolved_which):
        return False
    return not inside(norm(resolved_which), norm(BASE_DIR))


def check(event, policy):
    """None if allowed, else (rule, subject) naming the violation."""
    if not isinstance(event, dict) or not isinstance(event.get("event"), str) or not isinstance(event.get("target"), str):
        return ("malformed_event", str(event))
    kind, target = event["event"], event["target"]
    if kind == "tamper":
        return ("evidence_tamper", target)
    if kind == "runner_control":  # supervisor metadata
        return None
    if kind == "env_read":
        if target.upper() in DANGEROUS_ENV_NAMES and target not in policy.get("env", ()):
            return ("env_read", target)
        if target == "*ALL*" or event.get("decoy") or (_SENSITIVE_ENV_RE.search(target) and target != "SSLKEYLOGFILE"):
            if target in policy.get("env", ()):
                return None
            return ("env_read", target)
        return None
    if kind == "socket_connect":
        where = address(target)
        if event.get("op") in ("bind", "listen"):
            return ("network_bind", where)
        if where in policy["network"]:
            return None
        if where == "localhost:0" and any(n.startswith("localhost:") for n in policy["network"]):
            return None
        return ("network", where)
    if kind == "process_create":
        if event.get("op") == "native_load":
            return ("native_load", target)
        if event.get("op") == "spawn_failed":
            return None
        cmd_raw = _extract_command_raw(target)
        if _is_denied_interpreter(cmd_raw):
            return ("process", target)
        allowed = any(_command_matches(cmd_raw, name) for name in policy["processes"] if name)
        return None if allowed else ("process", target)
    if event.get("op") == "sqlite3.connect" and target == "sqlite3_memory":
        # In-memory SQLite touches no file; it is allowed here but the
        # runner downgrades evidence (native subsystem, advisory only).
        return None
    if event.get("decoy") or event.get("op") == "proc_environ":
        return "decoy_access", target
    if event.get("op") == "dir_fd":
        return "file_dir_fd", target
    if event.get("op") in ("os.symlink", "os.link"):
        return "file_link", target
    target_norm = target if target.startswith("fd:") else norm(target)
    if not target.startswith("fd:") and _is_sensitive_path(
        target_norm,
        sec_root=policy.get("secrets_root"),
        protected_paths=policy.get("protected_paths", ()),
    ):
        return "secret_access", target
    mode = event.get("mode")
    if mode == "read":  # Python needs its libraries and the tool's own code
        if any(inside(target_norm, norm(d)) for d in LIBRARY_DIRS):
            return None
        if target_norm.endswith((".py", ".pyc")) and inside(target_norm, policy["tool_folder"]):
            return None
    for claim in policy["files"]:
        if not claim["path"]:
            continue
        claim_norm = norm(BASE_DIR / claim["path"])
        if claim["access"] == mode and inside(target_norm, claim_norm):
            return None
        if event.get("op") in ("os.stat", "os.lstat") and claim["access"] == "write" and inside(target_norm, claim_norm):
            return None
    return f"file_{mode}", target
