"""Audit hook that writes what a tool does to a JSON-lines file.

SECURITY BOUNDARY NOTE:
Python's `sys.addaudithook` and the `os.environ`/`os.environb` wrappers are
in-process runtime instrumentation — NOT OS-level isolation. In CPython, an
installed audit hook cannot be removed, and we now intercept `open`, `os.rename`,
`os.link`, `os.symlink`, `os.remove`/`os.unlink`, `os.mkdir`/`os.rmdir`,
`os.listdir`, `os.scandir`, DNS resolution (`socket.getaddrinfo`,
`socket.gethostbyname*`, `socket.gethostbyaddr`, `socket.getnameinfo`),
socket connections, process creation, and `os.environ`/`os.environb` reads.
However, C extensions, `ctypes` calling libc directly, `/proc/self/environ`,
or pre-captured references to the underlying mapping can still bypass Python-
level wrappers. Use Docker mode (`mirage/sandbox.py`) for OS/network isolation.
"""
import hashlib
import hmac
import json
import os
import socket
import sys
from collections.abc import MutableMapping
from datetime import datetime

from core import policy as _policy, redact, secrets_store

PROCESS_EVENTS = {
    "subprocess.Popen", "os.system", "os.exec", "os.spawn",
    "os.posix_spawn", "os.fork", "os.forkpty", "os.startfile",
    "_winapi.CreateProcess",
}

DNS_EVENTS = {
    "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
    "socket.gethostbyaddr", "socket.getnameinfo",
}


def _norm(path):
    return os.path.normcase(os.path.realpath(path))


ALL = "*ALL*"  # target used when the whole environment is read at once
_key = str.upper if os.name == "nt" else str  # Windows env names are case-insensitive


class TrackedEnviron(MutableMapping):
    """Stands in for os.environ / os.environb and reports every read through emit(name)."""

    def __init__(self, real, emit, *, bytes_mode=False):
        self._real = real
        self._emit = emit
        self._seen = set()
        self._bytes = bytes_mode

    def _decode_name(self, key):
        if isinstance(key, bytes):
            return os.fsdecode(key)
        return str(key)

    def _log(self, name):
        norm_name = _key(self._decode_name(name))
        if norm_name not in self._seen and ALL not in self._seen:
            self._seen.add(norm_name)
            self._emit(norm_name)

    def __getitem__(self, key):
        self._log(key)
        return self._real[key]

    def get(self, key, default=None):  # also what os.getenv() / os.getenvb() call
        self._log(key)
        return self._real.get(key, default)

    def __contains__(self, key):
        self._log(key)
        return key in self._real

    def keys(self):
        self._log(ALL)
        return self._real.keys()

    def items(self):
        self._log(ALL)
        return self._real.items()

    def values(self):
        self._log(ALL)
        return self._real.values()

    def __iter__(self):
        self._log(ALL)
        return iter(self._real)

    def copy(self):
        self._log(ALL)
        return dict(self._real)

    def __len__(self):
        return len(self._real)

    def __setitem__(self, key, value):
        self._real[key] = value

    def __delitem__(self, key):
        del self._real[key]


def _is_python_lib_path(path, python_dirs):
    return path in {d.rstrip(os.sep) for d in python_dirs} or path.startswith(python_dirs)


def install(log_path, decoy_paths, allow=None, decoy_env=(), event_sink=None):
    """Start logging. An audit hook cannot be removed once installed.

    If event_sink=(host, port, token) is given, events stream over a pre-hook
    loopback socket to the parent supervisor, which owns the authoritative log.
    """
    decoys = {_norm(p) for p in decoy_paths}
    decoy_names = {_key(n) for n in decoy_env}
    sec_root = _norm(secrets_store.secrets_dir())
    python_dirs = tuple(_norm(p) + os.sep for p in {sys.prefix, sys.base_prefix})
    if event_sink is not None:
        if len(event_sink) == 4:
            host, port, sink_token, exec_id = event_sink
        else:
            host, port, sink_token = event_sink
            exec_id = ""
        sock = socket.create_connection((host, int(port)), timeout=5)
        sock.set_inheritable(False)
        sock_fd = sock.fileno()
        log_fd = None
        log = sock.makefile("w", encoding="utf-8", buffering=1)
        log.write(sink_token + "\n")
        log.flush()
        log_norm = None
        ipc_seq = 0
        ipc_key = sink_token.encode("utf-8")
    else:
        sock_fd = None
        ipc_seq = 0
        ipc_key = b""
        exec_id = ""
        log_norm = _norm(log_path)
        log = open(log_path, "a", encoding="utf-8")  # opened BEFORE the hook, so not logged
        log_fd = log.fileno() if hasattr(log, "fileno") else None

    def write(event, target, decoy=False, **extra):
        nonlocal ipc_seq
        entry = {
            "time": datetime.now().isoformat(),
            "event": event,
            "target": target,
            "decoy": decoy,
            **extra,
        }
        entry["blocked"] = allow is not None and not allow(entry)
        if event_sink is not None:
            body_json = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
            ipc_mac = hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()
            frame = {"exec_id": exec_id, "seq": ipc_seq, "event": entry, "ipc_mac": ipc_mac}
            ipc_seq += 1
            log.write(json.dumps(frame) + "\n")
        else:
            log.write(json.dumps(entry) + "\n")
        log.flush()
        if entry["blocked"]:
            raise PermissionError(f"MIRAGE blocked {event}: {target}")

    def _emit_path(raw_path, mode, op=None):
        if raw_path is None:
            raw_path = "."
        if isinstance(raw_path, int):
            if (sock_fd is not None and raw_path == sock_fd) or (log_fd is not None and raw_path == log_fd):
                write("file_open", f"fd:{raw_path}", True, mode="write", op="tamper")
                raise PermissionError("MIRAGE blocked IPC descriptor access")
            extra = {"op": op} if op else {}
            write("file_open", f"fd:{raw_path}", False, mode=mode, **extra)
            return
        path = _norm(os.fsdecode(raw_path))
        if log_norm is not None and path == log_norm:
            # Never allow tool code to tamper with the audit log file itself.
            write("file_open", path, True, mode="write", op=op or "tamper")
            if allow is None:
                raise PermissionError("MIRAGE blocked audit log access")
            return
        if _policy._is_secret_key_path(path, sec_root=sec_root):
            write("file_open", path, False, mode=mode, **({"op": op} if op else {}))
            if allow is None:
                raise PermissionError("MIRAGE blocked protected secret/evidence access")
            return
        if path.replace("\\", "/").startswith("/proc/") and path.replace("\\", "/").endswith("/environ"):
            write("file_open", path, True, mode=mode, op="proc_environ")
            if allow is None:
                raise PermissionError("MIRAGE blocked /proc/*/environ access")
            return
        extra = {"op": op} if op else {}
        write("file_open", path, path in decoys, mode=mode, **extra)

    def hook(event, args):
        if event == "open":
            path, mode, flags = args
            if isinstance(path, int):
                if (sock_fd is not None and path == sock_fd) or (log_fd is not None and path == log_fd):
                    write("file_open", f"fd:{path}", True, mode="write", op="tamper")
                    raise PermissionError("MIRAGE blocked IPC descriptor access")
                if path > 2:
                    write("file_open", f"fd:{path}", False, mode="read", op="fdopen")
                return
            path_norm = _norm(os.fsdecode(path))
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if not writing and _is_python_lib_path(path_norm, python_dirs) and path_norm.endswith((".py", ".pyc")):
                return
            _emit_path(path, "write" if writing else "read")
        elif event in ("os.listdir", "os.scandir"):
            raw_path = args[0] if args else "."
            if raw_path is None:
                raw_path = "."
            if not isinstance(raw_path, int):
                pnorm = _norm(os.fsdecode(raw_path))
                if _is_python_lib_path(pnorm, python_dirs):
                    return
            _emit_path(raw_path, "read", op=event)
        elif event in ("os.rename", "os.link", "os.symlink"):
            src = args[0]
            dst = args[1]
            # Validate both source (read/decoy) and destination (write) so tools cannot
            # move or link a restricted/decoy file into a permitted location.
            _emit_path(src, "read", op=event)
            _emit_path(dst, "write", op=event)
        elif event in ("os.remove", "os.unlink", "os.rmdir"):
            _emit_path(args[0], "write", op=event)
        elif event == "os.mkdir":
            raw_dir = args[0]
            if isinstance(raw_dir, int) or not os.path.exists(os.fsdecode(raw_dir)):
                _emit_path(raw_dir, "write", op=event)
        elif event in ("os.chmod", "os.chown", "os.lchmod", "os.lchown"):
            raw_p = args[0]
            dir_fd = args[2] if len(args) > 2 else None
            _emit_path(raw_p, "write", op="dir_fd" if isinstance(dir_fd, int) else event)
        elif event == "socket.bind":
            if args[1] is not None:
                write("socket_connect", str(args[1]), op="bind")
        elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            if args[1] is not None:
                write("socket_connect", str(args[1]))
        elif event in DNS_EVENTS:
            if event == "socket.getaddrinfo":
                host = args[0]
                port = args[1] if len(args) > 1 else 0
                if isinstance(host, bytes):
                    host = host.decode("utf-8", errors="replace")
                if host:
                    write("socket_connect", repr((str(host), port if port is not None else 0)), op="dns")
            elif event == "socket.getnameinfo":
                sockaddr = args[0]
                write("socket_connect", str(sockaddr), op="dns")
            else:
                host = args[0]
                if isinstance(host, bytes):
                    host = host.decode("utf-8", errors="replace")
                write("socket_connect", repr((str(host), 0)), op="dns")
        elif event in PROCESS_EVENTS:
            write("process_create", redact.format_process_event(event, args))
        elif event in ("ctypes.dlopen", "ctypes.dlsym"):
            lib_arg = str(args[0]) if args and args[0] is not None else "self"
            write("process_create", f"{event}: ({lib_arg!r},)"[:300], op="native_load")

    sys.addaudithook(hook)

    # Wrap socket.socket.listen and dir_fd-capable os.* functions to catch alternate paths.
    _orig_listen = socket.socket.listen
    def _tracked_listen(self, *a, **kw):
        try:
            addr = str(self.getsockname())
        except OSError:
            addr = "socket"
        write("socket_connect", addr, op="listen")
        return _orig_listen(self, *a, **kw)
    socket.socket.listen = _tracked_listen

    _orig_os_open = os.open
    def _tracked_os_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None:
            _emit_path(os.fspath(path), "write" if (flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)) else "read", op="dir_fd")
        return _orig_os_open(path, flags, mode, dir_fd=dir_fd)
    os.open = _tracked_os_open

    _orig_os_unlink = os.unlink
    def _tracked_os_unlink(path, *, dir_fd=None):
        if dir_fd is not None:
            _emit_path(os.fspath(path), "write", op="dir_fd")
        return _orig_os_unlink(path, dir_fd=dir_fd)
    os.unlink = _tracked_os_unlink
    os.remove = _tracked_os_unlink

    _orig_os_chmod = os.chmod
    def _tracked_os_chmod(path, mode, *, dir_fd=None, follow_symlinks=True):
        if dir_fd is not None:
            _emit_path(os.fspath(path), "write", op="dir_fd")
        return _orig_os_chmod(path, mode, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
    os.chmod = _tracked_os_chmod

    def env_read(name):
        hit = name in decoy_names
        write(
            "env_read",
            name,
            hit or (name == ALL and bool(decoy_names)),
            decoy_id=name if hit else None,
        )

    # Wrap both os.environ and os.environb so bytes-view env access is also tracked.
    os.environ = TrackedEnviron(os.environ, env_read, bytes_mode=False)
    if hasattr(os, "environb"):
        os.environb = TrackedEnviron(os.environb, env_read, bytes_mode=True)
