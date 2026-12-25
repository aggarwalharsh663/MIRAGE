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
import threading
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


def install(log_path, decoy_paths, allow=None, decoy_env=(), event_sink=None, secrets_root=None, protected_paths=()):
    """Start logging. An audit hook cannot be removed once installed.

    If event_sink=(host, port, token) is given, events stream over a pre-hook
    loopback socket to the parent supervisor, which owns the authoritative log.
    """
    decoys = {_norm(p) for p in decoy_paths}
    decoy_names = {_key(n) for n in decoy_env}
    sec_root = _norm(secrets_root) if secrets_root else _norm(secrets_store.secrets_dir())
    protected_set = frozenset(_norm(p) for p in (protected_paths or ()) if p)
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

    _in_monitor = threading.local()

    def _enter_monitor():
        was = getattr(_in_monitor, "active", False)
        _in_monitor.active = True
        return was

    def _exit_monitor(was):
        _in_monitor.active = was

    def _norm_safe(path):
        was = _enter_monitor()
        try:
            return _norm(path)
        finally:
            _exit_monitor(was)

    base_norm = _norm_safe(os.getcwd())
    data_dir_norm = _norm_safe(os.path.join(base_norm, "data"))
    _fd_paths: dict[int, str] = {}
    _orig_os_readlink = getattr(os, "readlink", None)

    def _resolve_dir_fd(raw_path, dir_fd):
        if isinstance(raw_path, int):
            if raw_path in _fd_paths:
                return _fd_paths[raw_path]
            if os.name == "posix" and _orig_os_readlink is not None:
                try:
                    return _orig_os_readlink(f"/proc/self/fd/{raw_path}")
                except OSError:
                    pass
            return raw_path
        p = os.fsdecode(raw_path)
        if os.path.isabs(p) or not isinstance(dir_fd, int):
            return p
        base = _fd_paths.get(dir_fd)
        if base is None and os.name == "posix" and _orig_os_readlink is not None:
            try:
                base = _orig_os_readlink(f"/proc/self/fd/{dir_fd}")
            except OSError:
                base = None
        return os.path.join(base, p) if base else p

    def _emit_path(raw_path, mode, op=None):
        if raw_path is None:
            raw_path = "."
        if isinstance(raw_path, int):
            if (sock_fd is not None and raw_path == sock_fd) or (log_fd is not None and raw_path == log_fd):
                write("file_open", f"fd:{raw_path}", True, mode="write", op="tamper")
                raise PermissionError("MIRAGE blocked IPC descriptor access")
            resolved_fd = _resolve_dir_fd(raw_path, None)
            if isinstance(resolved_fd, str):
                raw_path = resolved_fd
            else:
                extra = {"op": op} if op else {}
                write("file_open", f"fd:{raw_path}", False, mode=mode, **extra)
                return
        path = _norm_safe(os.fsdecode(raw_path))
        if log_norm is not None and path == log_norm:
            # Never allow tool code to tamper with the audit log file itself.
            write("file_open", path, True, mode="write", op=op or "tamper")
            if allow is None:
                raise PermissionError("MIRAGE blocked audit log access")
            return
        if _policy._is_sensitive_path(path, sec_root=sec_root, protected_paths=protected_set):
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
        if getattr(_in_monitor, "active", False):
            return
        was = _enter_monitor()
        try:
            _hook_inner(event, args)
        finally:
            _exit_monitor(was)

    def _hook_inner(event, args):
        if event == "open":
            path, mode, flags = args
            if isinstance(path, int):
                if (sock_fd is not None and path == sock_fd) or (log_fd is not None and path == log_fd):
                    write("file_open", f"fd:{path}", True, mode="write", op="tamper")
                    raise PermissionError("MIRAGE blocked IPC descriptor access")
                if path > 2:
                    write("file_open", f"fd:{path}", False, mode="read", op="fdopen")
                return
            path_norm = _norm_safe(os.fsdecode(path))
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if not writing and _is_python_lib_path(path_norm, python_dirs) and path_norm.endswith((".py", ".pyc")):
                return
            _emit_path(path, "write" if writing else "read")
        elif event in ("os.listdir", "os.scandir"):
            raw_path = args[0] if args else "."
            if raw_path is None:
                raw_path = "."
            if isinstance(raw_path, int):
                _emit_path(raw_path, "read", op="dir_fd")
                return
            pnorm = _norm_safe(os.fsdecode(raw_path))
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
        elif event == "os.truncate":
            raw_t = args[0]
            if isinstance(raw_t, int):
                if (sock_fd is not None and raw_t == sock_fd) or (log_fd is not None and raw_t == log_fd):
                    write("file_open", f"fd:{raw_t}", True, mode="write", op="tamper")
                    raise PermissionError("MIRAGE blocked IPC descriptor access")
                return
            _emit_path(raw_t, "write", op=event)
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
        if getattr(_in_monitor, "active", False):
            return _orig_os_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else _orig_os_open(path, flags, mode)
        was = _enter_monitor()
        try:
            resolved = _resolve_dir_fd(os.fspath(path), dir_fd) if dir_fd is not None else os.fspath(path)
            if dir_fd is not None:
                _emit_path(resolved, "write" if (flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)) else "read", op="dir_fd")
            resolved_norm = _norm_safe(os.fsdecode(resolved)) if isinstance(resolved, (str, bytes)) else None
        finally:
            _exit_monitor(was)
        fd_out = _orig_os_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else _orig_os_open(path, flags, mode)
        if isinstance(fd_out, int) and resolved_norm is not None and len(_fd_paths) < 4096:
            _fd_paths[fd_out] = resolved_norm
        return fd_out

    _orig_os_close = os.close
    def _tracked_os_close(fd):
        _fd_paths.pop(fd, None)
        return _orig_os_close(fd)

    _orig_os_unlink = os.unlink
    def _tracked_os_unlink(path, *, dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_unlink(path, dir_fd=dir_fd) if dir_fd is not None else _orig_os_unlink(path)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(path), dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_unlink(path, dir_fd=dir_fd)
        return _orig_os_unlink(path)

    _orig_os_chmod = os.chmod
    def _tracked_os_chmod(path, mode, *, dir_fd=None, follow_symlinks=True):
        if getattr(_in_monitor, "active", False):
            if dir_fd is not None:
                return _orig_os_chmod(path, mode, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
            return _orig_os_chmod(path, mode, follow_symlinks=follow_symlinks) if not follow_symlinks else _orig_os_chmod(path, mode)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(path), dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_chmod(path, mode, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if not follow_symlinks:
            return _orig_os_chmod(path, mode, follow_symlinks=follow_symlinks)
        return _orig_os_chmod(path, mode)

    _orig_os_rename = os.rename
    def _tracked_os_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd) if (src_dir_fd is not None or dst_dir_fd is not None) else _orig_os_rename(src, dst)
        if src_dir_fd is not None or dst_dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(src), src_dir_fd), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(os.fspath(dst), dst_dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        return _orig_os_rename(src, dst)

    _orig_os_replace = os.replace
    def _tracked_os_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd) if (src_dir_fd is not None or dst_dir_fd is not None) else _orig_os_replace(src, dst)
        if src_dir_fd is not None or dst_dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(src), src_dir_fd), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(os.fspath(dst), dst_dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        return _orig_os_replace(src, dst)

    _orig_os_link = os.link
    def _tracked_os_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
        if getattr(_in_monitor, "active", False):
            if src_dir_fd is not None or dst_dir_fd is not None:
                return _orig_os_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks)
            return _orig_os_link(src, dst, follow_symlinks=follow_symlinks) if not follow_symlinks else _orig_os_link(src, dst)
        if src_dir_fd is not None or dst_dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(src), src_dir_fd), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(os.fspath(dst), dst_dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks)
        if not follow_symlinks:
            return _orig_os_link(src, dst, follow_symlinks=follow_symlinks)
        return _orig_os_link(src, dst)

    _orig_os_symlink = os.symlink
    def _tracked_os_symlink(src, dst, target_is_directory=False, *, dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_symlink(src, dst, target_is_directory=target_is_directory, dir_fd=dir_fd) if dir_fd is not None else _orig_os_symlink(src, dst, target_is_directory=target_is_directory)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(os.fspath(src), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(os.fspath(dst), dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_symlink(src, dst, target_is_directory=target_is_directory, dir_fd=dir_fd)
        return _orig_os_symlink(src, dst, target_is_directory=target_is_directory)

    _orig_os_stat = os.stat
    def _tracked_os_stat(path, *, dir_fd=None, follow_symlinks=True):
        if getattr(_in_monitor, "active", False):
            if dir_fd is not None:
                return _orig_os_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
            return _orig_os_stat(path, follow_symlinks=follow_symlinks) if not follow_symlinks else _orig_os_stat(path)
        was = _enter_monitor()
        try:
            if isinstance(path, int) or dir_fd is not None:
                _emit_path(_resolve_dir_fd(path if isinstance(path, int) else os.fspath(path), dir_fd), "read", op="dir_fd")
            else:
                p_raw = os.fspath(path)
                p_norm = _norm_safe(os.fsdecode(p_raw))
                if p_norm not in (base_norm, data_dir_norm) and not _is_python_lib_path(p_norm, python_dirs):
                    _emit_path(p_raw, "read", op="os.stat")
        finally:
            _exit_monitor(was)
        if dir_fd is not None:
            return _orig_os_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if not follow_symlinks:
            return _orig_os_stat(path, follow_symlinks=follow_symlinks)
        return _orig_os_stat(path)

    _orig_os_lstat = os.lstat
    def _tracked_os_lstat(path, *, dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_lstat(path, dir_fd=dir_fd) if dir_fd is not None else _orig_os_lstat(path)
        was = _enter_monitor()
        try:
            if isinstance(path, int) or dir_fd is not None:
                _emit_path(_resolve_dir_fd(path if isinstance(path, int) else os.fspath(path), dir_fd), "read", op="dir_fd")
            else:
                p_raw = os.fspath(path)
                p_norm = _norm_safe(os.fsdecode(p_raw))
                if p_norm not in (base_norm, data_dir_norm) and not _is_python_lib_path(p_norm, python_dirs):
                    _emit_path(p_raw, "read", op="os.lstat")
        finally:
            _exit_monitor(was)
        return _orig_os_lstat(path, dir_fd=dir_fd) if dir_fd is not None else _orig_os_lstat(path)

    _orig_os_mkdir = os.mkdir
    def _tracked_os_mkdir(path, mode=0o777, *, dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_mkdir(path, mode, dir_fd=dir_fd) if dir_fd is not None else _orig_os_mkdir(path, mode)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(path), dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_mkdir(path, mode, dir_fd=dir_fd)
        return _orig_os_mkdir(path, mode)

    _orig_os_rmdir = os.rmdir
    def _tracked_os_rmdir(path, *, dir_fd=None):
        if getattr(_in_monitor, "active", False):
            return _orig_os_rmdir(path, dir_fd=dir_fd) if dir_fd is not None else _orig_os_rmdir(path)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(os.fspath(path), dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_rmdir(path, dir_fd=dir_fd)
        return _orig_os_rmdir(path)

    def _tracked_os_readlink(path, *, dir_fd=None):
        if _orig_os_readlink is None:
            raise NotImplementedError("os.readlink unavailable")
        if getattr(_in_monitor, "active", False):
            return _orig_os_readlink(path, dir_fd=dir_fd) if dir_fd is not None else _orig_os_readlink(path)
        was = _enter_monitor()
        try:
            p_raw = os.fspath(path)
            if dir_fd is not None:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "read", op="dir_fd")
            else:
                p_norm = _norm_safe(os.fsdecode(p_raw))
                if p_norm != base_norm and not _is_python_lib_path(p_norm, python_dirs):
                    _emit_path(p_raw, "read", op="os.readlink")
        finally:
            _exit_monitor(was)
        return _orig_os_readlink(path, dir_fd=dir_fd) if dir_fd is not None else _orig_os_readlink(path)

    _os_patches = {
        "open": _tracked_os_open,
        "close": _tracked_os_close,
        "unlink": _tracked_os_unlink,
        "remove": _tracked_os_unlink,
        "chmod": _tracked_os_chmod,
        "rename": _tracked_os_rename,
        "replace": _tracked_os_replace,
        "link": _tracked_os_link,
        "symlink": _tracked_os_symlink,
        "stat": _tracked_os_stat,
        "lstat": _tracked_os_lstat,
        "mkdir": _tracked_os_mkdir,
        "rmdir": _tracked_os_rmdir,
        "readlink": _tracked_os_readlink,
    }
    for _fn_name, _fn_impl in _os_patches.items():
        setattr(os, _fn_name, _fn_impl)
        _native_mod = sys.modules.get("posix") if os.name == "posix" else sys.modules.get("nt")
        if _native_mod is not None and hasattr(_native_mod, _fn_name):
            setattr(_native_mod, _fn_name, _fn_impl)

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
