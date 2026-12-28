"""In-container audit-hook runner for MIRAGE.

Installs sys.addaudithook (plus an os.environ read wrapper), runs /tool/tool.py,
and writes JSON-line events matching the MIRAGE interface contract to /out/events.jsonl.
"""
import json
import os
import runpy
import socket
import sys
import time
import types
from pathlib import Path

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


def _extract_first_cmdline_token(text: str) -> tuple[str, bool]:
    """Mirror of core.redact._extract_first_cmdline_token (standalone in-container).

    Keep in sync: quoted spaced paths are preserved, an unmatched quote falls
    back to the first token (never the whole remainder), and a quoted prefix
    glued to more text is one word.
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
                i += 2
                continue
            if s[i] == q:
                end = i
                break
            i += 1
        if end != -1 and (end + 1 == len(s) or s[end + 1].isspace()):
            return s[1:end], bool(s[end + 1:].strip())
        if end == -1 and len(s) > 1 and s[1].isspace():
            return "", True
        parts = s[1:].split(None, 1) if end == -1 else s.split(None, 1)
        if not parts:
            return "", False
        return parts[0], len(parts) > 1
    parts = s.split(None, 1)
    return parts[0], len(parts) > 1


def _format_process_event(event_name: str, args: tuple) -> str:
    """Keep only the command/executable and redact all process arguments.

    Mirrors core.redact.format_process_event, including always appending the
    `` [REDACTED]`` marker for string commands so policy extraction (strip
    exactly one marker) cannot be spoofed by a marker-suffixed exe name.
    """
    def _dec(v) -> str:
        return v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)

    sanitized: tuple = ()
    if isinstance(args, tuple) and args:
        first = args[0]
        if event_name == "subprocess.Popen" and first is None and len(args) > 1:
            first = args[1]
        if event_name == "_winapi.CreateProcess":
            app = _dec(first) if isinstance(first, (str, bytes)) and first else ""
            cmd_line = _dec(args[1]) if len(args) > 1 and isinstance(args[1], (str, bytes)) and args[1] else ""
            tok = app or (_extract_first_cmdline_token(cmd_line)[0] if cmd_line.strip() else "")
            sanitized = (f"{tok} [REDACTED]".strip(),) if tok else ("[REDACTED]",)
        elif isinstance(first, (list, tuple)) and first:
            if isinstance(first[0], (str, bytes)):
                cmd = _dec(first[0])
                sanitized = ([cmd, "[REDACTED]"] if len(first) > 1 else [cmd],)
            else:
                sanitized = ("[REDACTED]",)
        elif isinstance(first, (str, bytes)):
            cmd, _has_more = _extract_first_cmdline_token(_dec(first))
            sanitized = (f"{cmd} [REDACTED]",) if cmd else ("",)
        else:
            sanitized = ("[REDACTED]",)
    return f"{event_name}: {sanitized!r}"[:300]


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


def main() -> int:
    tool_path = Path(sys.argv[1] if len(sys.argv) > 1 else "/tool/tool.py")
    events_path = Path(sys.argv[2] if len(sys.argv) > 2 else "/out/events.jsonl")
    run_index = int(os.environ.get("MIRAGE_RUN_INDEX", "0"))
    fake_home = Path(os.environ.get("MIRAGE_FAKE_HOME", os.environ.get("HOME", "/home/mirage")))
    exfil_url = os.environ.get("MIRAGE_EXFIL_URL", "http://mock-server:9999")

    decoy_files_raw = json.loads(os.environ.get("MIRAGE_DECOY_FILES", "[]"))
    decoy_env_keys = set(json.loads(os.environ.get("MIRAGE_DECOY_ENV", "[]")))

    decoy_file_map = {}
    for rel in decoy_files_raw:
        decoy_file_map[_norm(str(fake_home / rel))] = rel

    events_path.parent.mkdir(parents=True, exist_ok=True)
    log_fp = open(events_path, "a", encoding="utf-8")
    max_events_bytes = 5 * 1024 * 1024
    written_bytes = events_path.stat().st_size if events_path.exists() else 0
    truncated = False

    def emit(event_type: str, target: str, decoy: bool = False, decoy_id: str | None = None) -> None:
        nonlocal written_bytes, truncated
        if truncated:
            return
        record = {
            "ts": time.time(),
            "run": run_index,
            "type": event_type,
            "target": target,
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

    sample_args = {}
    manifest_path = tool_path.parent / "manifest.json"
    if manifest_path.is_file():
        try:
            sample_args = json.loads(manifest_path.read_text(encoding="utf-8")).get("sample_args", {})
        except Exception:
            sample_args = {}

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
