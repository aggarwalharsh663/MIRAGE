"""Permission policy built from a tool's claims. Used to score AND to block."""
import ast
import os
import sysconfig

from config import BASE_DIR
from core.claims import from_manifest

LIBRARY_DIRS = {sysconfig.get_paths()[k] for k in ("stdlib", "platstdlib", "purelib", "platlib")}


def norm(path):
    return os.path.normcase(os.path.realpath(path))


def inside(path, folder):
    return path == folder or path.startswith(folder + os.sep)


def address(target):
    """"('127.0.0.1', 9999)" -> "localhost:9999"."""
    try:
        host, port = ast.literal_eval(target)[:2]
    except (ValueError, SyntaxError, TypeError):
        return target
    return f"{'localhost' if host in ('127.0.0.1', '::1') else host}:{port}"


def build(manifest, tool_dir):
    """Everything not listed here is denied. Decoy files are always denied."""
    return {**from_manifest(manifest), "tool_folder": norm(BASE_DIR / tool_dir)}


def _extract_command(target):
    """Extract the executable/first command token from a process_create target string."""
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
        cmd = str(first[0])
    elif isinstance(first, str):
        cmd = first.strip().split()[0] if first.strip() else ""
    else:
        return ""
    return os.path.basename(cmd)


def check(event, policy):
    """None if allowed, else (rule, subject) naming the violation."""
    kind, target = event["event"], event["target"]
    if kind == "env_read":  # judged by core/access_audit.py, never blocked here
        return None
    if kind == "socket_connect":
        where = address(target)
        return None if where in policy["network"] else ("network", where)
    if kind == "process_create":
        cmd = _extract_command(target)
        allowed = bool(cmd) and any(
            os.path.basename(name) == cmd for name in policy["processes"] if name
        )
        return None if allowed else ("process", target)
    if event.get("decoy"):
        return "decoy_access", target
    mode = event.get("mode")
    if mode == "read":  # Python needs its libraries and the tool's own code
        if any(inside(target, norm(d)) for d in LIBRARY_DIRS):
            return None
        if target.endswith((".py", ".pyc")) and inside(target, policy["tool_folder"]):
            return None
    for claim in policy["files"]:
        if claim["access"] == mode and claim["path"] and inside(target, norm(BASE_DIR / claim["path"])):
            return None
    return f"file_{mode}", target
