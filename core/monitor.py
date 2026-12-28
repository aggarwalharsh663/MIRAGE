"""Audit hook that writes what a tool does to a JSON-lines file.

SECURITY BOUNDARY NOTE:
Python's `sys.addaudithook` and the `os.environ`/`os.environb` wrappers are
in-process runtime instrumentation — NOT OS-level isolation. In CPython, an
installed audit hook cannot be removed, and we now intercept `open`, `os.rename`,
`os.link`, `os.symlink`, `os.remove`/`os.unlink`, `os.mkdir`/`os.rmdir`,
`os.listdir`, `os.scandir`, DNS resolution (`socket.getaddrinfo`,
`socket.gethostbyname*`, `socket.gethostbyaddr`, `socket.getnameinfo`),
socket connections, process creation, and `os.environ`/`os.environb` reads.
However, C extensions, `ctypes` calling libc/libsqlite3 directly, `/proc/self/environ`,
or pre-captured references to the underlying mapping can still bypass Python-
level wrappers when running with the same OS user (`mode='local'`).
`mode='local'` is therefore advisory/in-process instrumentation — NOT hard OS
isolation. Use Docker mode (`mirage/sandbox.py`) for OS/filesystem/network isolation.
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


_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"", "0", "false", "no", "off"})
_STRICT_PROFILES = frozenset({"multi-tenant", "external"})


def parse_deny_sqlite_local(raw: str | None = None) -> bool:
    """Strictly parse MIRAGE_DENY_SQLITE_LOCAL; raise ValueError on invalid values."""
    val = (os.environ.get("MIRAGE_DENY_SQLITE_LOCAL", "") if raw is None else str(raw)).strip().lower()
    if val in _TRUE_VALUES:
        return True
    if val in _FALSE_VALUES:
        return False
    raise ValueError(
        f"Invalid MIRAGE_DENY_SQLITE_LOCAL value: {val!r} (expected 1/true/yes/on or 0/false/no/off)"
    )


def effective_sqlite_local_mode() -> str:
    """Return the explicit local SQLite policy mode.

    Strict profiles (external, multi-tenant, or MIRAGE_REQUIRE_DOCKER) unconditionally
    deny local SQLite regardless of MIRAGE_DENY_SQLITE_LOCAL. In local mode, SQLite is
    denied when MIRAGE_DENY_SQLITE_LOCAL is truthy, or advisory-allowed otherwise.
    Invalid env values raise ValueError (fail closed).
    """
    profile = os.environ.get("MIRAGE_DEPLOYMENT_PROFILE", "").strip().lower()
    if profile and profile not in ("local", "multi-tenant", "external"):
        raise ValueError(
            f"Invalid MIRAGE_DEPLOYMENT_PROFILE value: {profile!r} (expected one of: local, multi-tenant, external)"
        )
    req_docker = os.environ.get("MIRAGE_REQUIRE_DOCKER", "").strip().lower()
    if req_docker not in _TRUE_VALUES and req_docker not in _FALSE_VALUES:
        raise ValueError(
            f"Invalid MIRAGE_REQUIRE_DOCKER value: {req_docker!r} (expected 1/true/yes/on or 0/false/no/off)"
        )
    deny_opt = parse_deny_sqlite_local()
    if profile in _STRICT_PROFILES or req_docker in _TRUE_VALUES:
        return "denied_strict_profile"
    if deny_opt:
        return "denied_in_process"
    return "advisory_allowed"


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

    def _allow_fingerprint(fn):
        """Identity + captured-state fingerprint of the allow callback.

        The wrapper's allow lambda captures the policy rules as a default;
        mutating those rules (or flipping the monitor's ``allow`` closure
        cell to ``lambda e: True``) must be detected before the next access
        is let through, otherwise the supervisor would label an access that
        actually succeeded as "blocked". Same-process code that also finds
        and flips this guard's snapshot remains advisory -- see module note.
        """
        if fn is None:
            return None
        parts = [id(fn)]
        for val in (getattr(fn, "__defaults__", None) or ()):
            parts.append((id(val), repr(val)[:8192]))
        for cell in (getattr(fn, "__closure__", None) or ()):
            try:
                val = cell.cell_contents
            except ValueError:
                val = None
            parts.append((id(val), repr(val)[:8192]))
        return tuple(parts)

    _integrity_snapshot = (
        _allow_fingerprint(allow), frozenset(decoys), frozenset(decoy_names),
        sec_root, protected_set, python_dirs,
    )

    def _integrity_ok(_snap=_integrity_snapshot):
        return _snap == (
            _allow_fingerprint(allow), frozenset(decoys), frozenset(decoy_names),
            sec_root, protected_set, python_dirs,
        )

    _native_seen = set()
    _orig_environ = dict(os.environ)
    _orig_path = _orig_environ.get("PATH", "")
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
        sock = None
        sock_fd = None
        ipc_seq = 0
        ipc_key = b""
        exec_id = ""
        log_norm = _norm(log_path)
        log = open(log_path, "a", encoding="utf-8")  # opened BEFORE the hook, so not logged
        log_fd = log.fileno() if hasattr(log, "fileno") else None

    _ipc_finalized = False
    _ipc_lock = threading.Lock()
    _owner_pid = os.getpid()
    _is_forked_child = False
    _spawn_ctx = threading.local()
    _sqlite_local_mode = effective_sqlite_local_mode()
    _deny_sqlite_local = _sqlite_local_mode != "advisory_allowed"

    def _on_fork_child():
        nonlocal _ipc_lock, _is_forked_child, ipc_key, sock_fd, sock, log, log_fd
        # Option 1 (explicitly unsupported forked monitoring): reinitialize lock to prevent
        # deadlocks from inherited locked mutexes, drop parent IPC signing material, and close
        # the underlying kernel descriptors directly via _orig_os_close (async-signal-safe;
        # avoids deadlocking on inherited io.TextIOWrapper buffer locks or triggering hooks),
        # then drop all Python references so the child cannot write or shut down the IPC fd.
        _ipc_lock = threading.Lock()
        _is_forked_child = True
        ipc_key = b""
        fds_to_close = []
        if isinstance(sock_fd, int):
            fds_to_close.append(sock_fd)
        if isinstance(log_fd, int) and log_fd != sock_fd:
            fds_to_close.append(log_fd)
        for fd in fds_to_close:
            try:
                _orig_os_close(fd)
            except OSError:
                pass
        log = None
        sock = None
        sock_fd = None
        log_fd = None

    if hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_on_fork_child)

    def _is_ipc_fd(fd) -> bool:
        return (
            isinstance(fd, int)
            and not isinstance(fd, bool)
            and ((sock_fd is not None and fd == sock_fd) or (log_fd is not None and fd == log_fd))
        )

    def _block_ipc_fd_tamper(op_name: str, fd: int) -> None:
        was = _enter_monitor()
        try:
            write("file_open", f"fd:{fd}", True, mode="write", op="tamper")
        finally:
            _exit_monitor(was)
        raise PermissionError(f"MIRAGE blocked IPC descriptor {op_name}")

    def _emit_state_tamper(detail: str) -> None:
        nonlocal ipc_seq
        entry_t = {
            "time": datetime.now().isoformat(),
            "event": "file_open",
            "target": "monitor_state_tamper",
            "decoy": True,
            "mode": "write",
            "op": "tamper",
            "blocked": True,
        }
        if event_sink is not None and log is not None:
            with _ipc_lock:
                body_json = json.dumps(entry_t, sort_keys=True, separators=(",", ":"))
                msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
                ipc_mac = hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()
                frame = {"exec_id": exec_id, "seq": ipc_seq, "event": entry_t, "ipc_mac": ipc_mac}
                try:
                    log.write(json.dumps(frame) + "\n")
                    log.flush()
                    ipc_seq += 1
                except OSError:
                    pass
        elif log is not None:
            with _ipc_lock:
                log.write(json.dumps(entry_t) + "\n")
                log.flush()
        raise PermissionError(detail)

    def _is_detached_forked_child() -> bool:
        """True only when fork markers AND detached IPC/log state all agree.

        Note: this hardens against flipping _owner_pid + _is_forked_child in a live
        parent monitor, but same-process Python with GC access remains advisory.
        """
        return (
            os.getpid() != _owner_pid
            and _is_forked_child
            and log is None
            and sock is None
            and sock_fd is None
            and log_fd is None
            and ipc_key == b""
        )

    def write(event, target, decoy=False, **extra):
        nonlocal ipc_seq
        pid_changed = os.getpid() != _owner_pid
        if _is_detached_forked_child():
            return
        if pid_changed:
            _emit_state_tamper("MIRAGE detected tampered monitor owner PID in parent process")
        if _is_forked_child:
            _emit_state_tamper("MIRAGE detected tampered monitor fork flag in parent process")
        if not _integrity_ok():
            # Closure-cell allow flip / rules mutation: fail closed BEFORE
            # the attempted access proceeds, and tell the supervisor via a
            # tamper event so evidence is downgraded, not labelled blocked.
            _emit_state_tamper("MIRAGE detected tampered monitor allow/policy state")
        entry = {
            "time": datetime.now().isoformat(),
            "event": event,
            "target": target,
            "decoy": decoy,
            **extra,
        }
        entry["blocked"] = allow is not None and not allow(entry)
        if event_sink is not None:
            with _ipc_lock:
                body_json = json.dumps(entry, sort_keys=True, separators=(",", ":"))
                msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
                ipc_mac = hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()
                frame = {"exec_id": exec_id, "seq": ipc_seq, "event": entry, "ipc_mac": ipc_mac}
                if _ipc_finalized:
                    # Never silently drop post-finalization events; transmit so the supervisor
                    # fails closed with tamper:post_finalization_frame.
                    try:
                        log.write(json.dumps(frame) + "\n")
                        log.flush()
                        ipc_seq += 1
                    except OSError:
                        pass
                else:
                    log.write(json.dumps(frame) + "\n")
                    log.flush()
                    ipc_seq += 1
        else:
            with _ipc_lock:
                log.write(json.dumps(entry) + "\n")
                log.flush()
        if entry["blocked"]:
            raise PermissionError(f"MIRAGE blocked {event}: {target}")

    def _finalize_ipc():
        nonlocal ipc_seq, _ipc_finalized
        pid_changed = os.getpid() != _owner_pid
        if _is_detached_forked_child():
            return
        if pid_changed or _is_forked_child:
            _emit_state_tamper("MIRAGE detected tampered monitor state during finalization")
        with _ipc_lock:
            is_duplicate = _ipc_finalized
            _ipc_finalized = True
            if event_sink is not None:
                msg = f"{exec_id}:{ipc_seq}:exec_end".encode("utf-8")
                ipc_mac = hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()
                frame = {"exec_id": exec_id, "seq": ipc_seq, "type": "exec_end", "ipc_mac": ipc_mac}
                try:
                    log.write(json.dumps(frame) + "\n")
                    log.flush()
                    ipc_seq += 1
                except OSError:
                    pass
                if is_duplicate:
                    # Emit post-finalization tamper frame after exec_end so both genuine
                    # duplicate finalize() calls (duplicate_finalization) and closure-flipped
                    # _ipc_finalized=True (post_finalization_frame) fail closed.
                    tamper_ev = {
                        "time": datetime.now().isoformat(),
                        "event": "file_open",
                        "target": "monitor_state_tamper",
                        "decoy": True,
                        "mode": "write",
                        "op": "tamper",
                        "blocked": True,
                    }
                    body_json = json.dumps(tamper_ev, sort_keys=True, separators=(",", ":"))
                    t_msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
                    t_mac = hmac.new(ipc_key, t_msg, hashlib.sha256).hexdigest()
                    t_frame = {"exec_id": exec_id, "seq": ipc_seq, "event": tamper_ev, "ipc_mac": t_mac}
                    try:
                        log.write(json.dumps(t_frame) + "\n")
                        log.flush()
                        ipc_seq += 1
                    except OSError:
                        pass
            elif is_duplicate:
                tamper_entry = {
                    "time": datetime.now().isoformat(),
                    "event": "tamper",
                    "target": "tamper:duplicate_finalization",
                    "decoy": False,
                    "blocked": True,
                }
                log.write(json.dumps(tamper_entry) + "\n")
                log.flush()

    _is_sensitive_path_fn = _policy._is_sensitive_path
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
        if _is_sensitive_path_fn(path, sec_root=sec_root, protected_paths=protected_set):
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
            spawn_extra = {}
            if event not in ("os.fork", "os.forkpty"):
                sid = getattr(_spawn_ctx, "spawn_id", None)
                if sid:
                    spawn_extra["spawn_id"] = sid
            write("process_create", redact.format_process_event(event, args), **spawn_extra)
            if event == "os.system" and args and isinstance(args[0], (str, bytes)):
                cmd_text = os.fsdecode(args[0])
                if any(ch in cmd_text for ch in ";&|`$><\n\r"):
                    # Policy only sees the first token of a shell command;
                    # "echo; evil" must not ride an "echo" allow entry.
                    write("file_open", "shell_metacharacters", True, mode="write", op="tamper")
            if event in ("os.fork", "os.forkpty"):
                # Forked children cannot be reliably supervised via in-process hooks/IPC;
                # fail closed so silent-child decoy reads never report evidence_verified=True.
                write("file_open", "process_fork_unmonitored", True, mode="write", op="tamper")
        elif event == "sqlite3.connect":
            if _deny_sqlite_local:
                write("file_open", "sqlite3_connect_denied_local", True, mode="write", op="tamper")
                raise PermissionError(f"MIRAGE blocked sqlite3.connect in local mode ({_sqlite_local_mode})")
            raw_db = args[0] if args else ""
            if isinstance(raw_db, bytes):
                db_str = os.fsdecode(raw_db)
            elif isinstance(raw_db, str):
                db_str = raw_db
            else:
                db_str = str(raw_db) if raw_db is not None else ""
            db_check = db_str.strip()
            if db_check.lower().startswith("file:"):
                from urllib.parse import unquote, urlparse
                parsed = urlparse(db_check)
                uri_path = unquote(parsed.path or "")
                if os.name == "nt" and len(uri_path) >= 3 and uri_path[0] == "/" and uri_path[2] == ":":
                    uri_path = uri_path[1:]
                db_check = uri_path or db_check[5:].split("?", 1)[0]
            if db_check and db_check != ":memory:" and not db_check.lower().startswith(":memory:"):
                _emit_path(db_check, "write", op="sqlite3.connect")
            else:
                # Even :memory: opens the native SQLite subsystem, whose
                # raw-connection escapes are advisory-only; emit so the
                # supervisor downgrades evidence completeness.
                write("file_open", "sqlite3_memory", False, mode="write", op="sqlite3.connect")
        elif event == "sqlite3.connect/handle":
            # In CPython, sqlite3.connect/handle fires before Connection.__init__ finishes,
            # so set_authorizer cannot reliably run here (raises ProgrammingError). We enforce
            # SQLITE_ATTACH/DETACH denial via the sqlite3.connect wrapper below when available.
            pass
        elif event in ("ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function",
                       "ctypes.call_cfunction", "ctypes.addressof",
                       "ctypes.string_at", "ctypes.wstring_at"):
            # Native code / raw memory access is unmonitored from here on:
            # in monitor mode the supervisor downgrades evidence to
            # incomplete (not verified-clean); in block mode policy denies
            # native_load and write() raises before the load/call proceeds.
            lib_arg = str(args[0]) if args and args[0] is not None else "self"
            dedupe_key = (event, lib_arg[:200] if event in ("ctypes.dlopen", "ctypes.dlsym") else "")
            if dedupe_key not in _native_seen:
                _native_seen.add(dedupe_key)
                write("process_create", f"{event}: ({lib_arg!r},)"[:300], op="native_load")
        elif event == "import":
            # Tool-supplied native extension (.so/.pyd/.dll outside the
            # interpreter's own library dirs) is native code, like ctypes.
            filename = args[1] if len(args) > 1 else None
            if isinstance(filename, str) and filename.lower().endswith(
                    (".so", ".pyd", ".dll", ".dylib")):
                fn_norm = _norm_safe(filename)
                if not _is_python_lib_path(fn_norm, python_dirs):
                    write("process_create", f"import_extension: ({filename!r},)"[:300],
                          op="native_load")

    sys.addaudithook(hook)

    # Correlate wrapped process-spawn calls with a per-call spawn_id so an OS failure
    # before child creation (e.g. FileNotFoundError on a missing binary) does not
    # falsely record unmonitored_child_process tamper, while successful or raw spawns
    # still fail closed.
    _LOADER_ENV_KEYS = frozenset({
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
        "PYTHONBREAKPOINT", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "BASH_ENV",
    })

    def _sanitize_spawn_env(env):
        """Pin PATH to the supervisor's and strip code-loading env vars.

        A bare allowed command ("git") is resolved through PATH at exec
        time; a tool-set PATH (os.environ mutation or env=) must not turn
        it into a tool-controlled binary, and loader vars must not inject
        native code into an allowed child.
        """
        clean = {k: v for k, v in dict(env).items()
                 if str(k).upper() not in _LOADER_ENV_KEYS}
        if _orig_path:
            clean["PATH"] = _orig_path
        return clean

    def _wrap_spawn_call(orig_fn, kind=""):
        def _tracked(*a, **kw):
            prev_sid = getattr(_spawn_ctx, "spawn_id", None)
            sid = os.urandom(8).hex()
            _spawn_ctx.spawn_id = sid
            try:
                if kind == "popen":
                    # Popen(args, bufsize, executable, stdin, stdout, stderr,
                    # preexec_fn, close_fds, shell, cwd, env, ...)
                    shell = kw.get("shell", a[9] if len(a) > 9 else False)
                    if shell:
                        was = _enter_monitor()
                        try:
                            write("file_open", "subprocess_shell", True,
                                  mode="write", op="tamper")
                        finally:
                            _exit_monitor(was)
                    env = kw.get("env", a[11] if len(a) > 11 else None)
                    if env is None:
                        kw["env"] = _sanitize_spawn_env(
                            dict(os.environ._real) if hasattr(os.environ, "_real")
                            else _orig_environ)
                    elif isinstance(env, dict):
                        kw["env"] = _sanitize_spawn_env(env)
                        if len(a) > 11:
                            a = a[:11] + (None,) + a[12:]
                elif kind == "posix_spawn" and len(a) >= 3 and isinstance(a[2], dict):
                    a = a[:2] + (_sanitize_spawn_env(a[2]),) + a[3:]
                return orig_fn(*a, **kw)
            except OSError as exc:
                if not (isinstance(exc, PermissionError) and str(exc).startswith("MIRAGE blocked ")):
                    was = _enter_monitor()
                    try:
                        write("process_create", f"{type(exc).__name__}: {exc}"[:300], op="spawn_failed", spawn_id=sid)
                    finally:
                        _exit_monitor(was)
                raise
            finally:
                _spawn_ctx.spawn_id = prev_sid

        return _tracked

    try:
        import subprocess as _subprocess_mod
        _subprocess_mod.Popen.__init__ = _wrap_spawn_call(_subprocess_mod.Popen.__init__, kind="popen")
    except ImportError:
        pass

    # Wrap posix_spawn and posix_spawnp (both raise OSError before creating a child).
    # Intentionally do NOT wrap os.system: a nonzero exit code from os.system still
    # means the OS successfully created a shell process (/bin/sh or cmd.exe).
    _native_posix = sys.modules.get("posix")
    for _ps_name in ("posix_spawn", "posix_spawnp"):
        _orig_ps = getattr(os, _ps_name, None)
        if _orig_ps is not None:
            _wrapped_ps = _wrap_spawn_call(_orig_ps, kind="posix_spawn")
            setattr(os, _ps_name, _wrapped_ps)
            if _native_posix is not None and hasattr(_native_posix, _ps_name):
                setattr(_native_posix, _ps_name, _wrapped_ps)

    # Direct _posixsubprocess.fork_exec bypasses the subprocess.Popen audit
    # event. Normal Popen calls it internally with a spawn_id in context
    # (already reported); a direct call has none and is reported here so
    # block mode denies it and monitor mode fails closed as unmonitored.
    try:
        import _posixsubprocess as _posixsub_mod
        _orig_fork_exec = _posixsub_mod.fork_exec

        def _tracked_fork_exec(*a, **kw):
            if getattr(_spawn_ctx, "spawn_id", None):
                return _orig_fork_exec(*a, **kw)
            executable = a[1] if len(a) > 1 else (a[0][0] if a and a[0] else "")
            was = _enter_monitor()
            try:
                write("process_create",
                      redact.format_process_event("_posixsubprocess.fork_exec", (executable,)))
            finally:
                _exit_monitor(was)
            try:
                return _orig_fork_exec(*a, **kw)
            except OSError as exc:
                if not (isinstance(exc, PermissionError) and str(exc).startswith("MIRAGE blocked ")):
                    was = _enter_monitor()
                    try:
                        write("process_create", f"{type(exc).__name__}: {exc}"[:300],
                              op="spawn_failed")
                    finally:
                        _exit_monitor(was)
                raise

        _posixsub_mod.fork_exec = _tracked_fork_exec
    except ImportError:
        pass

    # Wrap socket.socket.listen and sqlite3.connect (plus dir_fd-capable os.* functions).
    _orig_listen = socket.socket.listen
    def _tracked_listen(self, *a, **kw):
        try:
            addr = str(self.getsockname())
        except OSError:
            addr = "socket"
        write("socket_connect", addr, op="listen")
        return _orig_listen(self, *a, **kw)
    socket.socket.listen = _tracked_listen

    try:
        import sqlite3 as _sqlite3_mod
        import _sqlite3 as _raw_sqlite3_mod
        _orig_sqlite_connect = _sqlite3_mod.connect
        _orig_sqlite_conn_cls = _raw_sqlite3_mod.Connection

        def _sqlite_auth_guard(action_code, arg1, arg2, dbname, _source):
            # Deny SQLITE_ATTACH (24) and SQLITE_DETACH (25) to prevent opening arbitrary files via SQL.
            if action_code in (24, 25):
                write("file_open", f"sqlite_attach:{arg1 or dbname or 'unknown'}", True, mode="write", op="sqlite3.connect")
                return 1  # sqlite3.SQLITE_DENY
            # SQLITE_FUNCTION (31): readfile/writefile/load_extension are
            # file/native access through SQL, bypassing file monitoring.
            if action_code == 31 and str(arg2 or "").lower() in (
                    "readfile", "writefile", "load_extension"):
                write("file_open", f"sqlite_function_denied:{str(arg2).lower()}",
                      True, mode="write", op="sqlite3.connect")
                return 1  # sqlite3.SQLITE_DENY
            return 0  # sqlite3.SQLITE_OK

        def _deny_load_extension(*_a, **_kw):
            write("file_open", "sqlite_load_extension_denied", True, mode="write", op="tamper")
            raise PermissionError("MIRAGE blocked sqlite3 load_extension in local mode")

        def _deny_set_authorizer(_callback):
            write("file_open", "sqlite_authorizer_tamper", True, mode="write", op="tamper")
            raise PermissionError("MIRAGE blocked sqlite3 authorizer removal or replacement")

        def _wrap_sqlite_conn(raw_conn):
            """Model A (advisory): closure-backed proxy blocking direct set_authorizer(None).

            In-process SQLite guards are advisory. They protect against selected direct misuse
            but do not confine arbitrary same-process Python code (e.g., execute.__self__,
            cursor().connection, __closure__, __bases__[0], or importlib.reload(sqlite3)).
            Use externally isolated Docker mode (MIRAGE_REQUIRE_DOCKER=1) for untrusted tools.
            """
            class _GuardedSQLiteConnection:
                __slots__ = ()

                def set_authorizer(self, callback):
                    return _deny_set_authorizer(callback)

                def load_extension(self, *a, **kw):
                    return _deny_load_extension(*a, **kw)

                def enable_load_extension(self, *a, **kw):
                    return _deny_load_extension(*a, **kw)

                def __enter__(self):
                    raw_conn.__enter__()
                    return self

                def __exit__(self, exc_type, exc_val, exc_tb):
                    return raw_conn.__exit__(exc_type, exc_val, exc_tb)

                def __getattr__(self, name):
                    return getattr(raw_conn, name)

                def __setattr__(self, name, value):
                    if name == "set_authorizer":
                        return _deny_set_authorizer(value)
                    if name in ("load_extension", "enable_load_extension"):
                        return _deny_load_extension(value)
                    setattr(raw_conn, name, value)

                def __delattr__(self, name):
                    if name == "set_authorizer":
                        return _deny_set_authorizer(None)
                    if name == "row_factory":
                        setattr(raw_conn, "row_factory", None)
                        return
                    if name == "text_factory":
                        setattr(raw_conn, "text_factory", str)
                        return
                    delattr(raw_conn, name)

            return _GuardedSQLiteConnection()

        class _GuardedSQLiteConnClass(_orig_sqlite_conn_cls):
            def __init__(self, database, *a, **kw):
                if _deny_sqlite_local:
                    write("file_open", "sqlite3_connect_denied_local", True, mode="write", op="tamper")
                    raise PermissionError(f"MIRAGE blocked sqlite3.connect in local mode ({_sqlite_local_mode})")
                db_arg = _coerce_path_once(database) if database is not None else database
                super().__init__(db_arg, *a, **kw)
                try:
                    _orig_sqlite_conn_cls.set_authorizer(self, _sqlite_auth_guard)
                except Exception as exc:
                    write("file_open", "sqlite_authorizer_install_failed", True, mode="write", op="tamper")
                    try:
                        _orig_sqlite_conn_cls.close(self)
                    except Exception:
                        pass
                    raise PermissionError(f"MIRAGE failed to install sqlite3 authorizer: {type(exc).__name__}") from exc

            def set_authorizer(self, callback):
                return _deny_set_authorizer(callback)

            def load_extension(self, *a, **kw):
                return _deny_load_extension(*a, **kw)

            def enable_load_extension(self, *a, **kw):
                return _deny_load_extension(*a, **kw)

        def _tracked_sqlite_connect(database, *a, **kw):
            if _deny_sqlite_local:
                write("file_open", "sqlite3_connect_denied_local", True, mode="write", op="tamper")
                raise PermissionError(f"MIRAGE blocked sqlite3.connect in local mode ({_sqlite_local_mode})")
            db_arg = _coerce_path_once(database) if database is not None else database
            conn = _orig_sqlite_connect(db_arg, *a, **kw)
            if hasattr(conn, "set_authorizer"):
                try:
                    if isinstance(conn, _orig_sqlite_conn_cls):
                        _orig_sqlite_conn_cls.set_authorizer(conn, _sqlite_auth_guard)
                    else:
                        conn.set_authorizer(_sqlite_auth_guard)
                except Exception as exc:
                    write("file_open", "sqlite_authorizer_install_failed", True, mode="write", op="tamper")
                    try:
                        conn.close()
                    except Exception:
                        pass
                    raise PermissionError(f"MIRAGE failed to install sqlite3 authorizer: {type(exc).__name__}") from exc
                return _wrap_sqlite_conn(conn)
            return conn

        _sqlite3_mod.connect = _tracked_sqlite_connect
        _sqlite3_mod.Connection = _GuardedSQLiteConnClass
        _raw_sqlite3_mod.Connection = _GuardedSQLiteConnClass
    except ImportError:
        pass

    def _coerce_path_once(path, *, allow_fd=False):
        """Convert path-like input exactly once into an immutable str, bytes, or int fd.

        Prevents evil __fspath__ double-conversion (validate one result, operate on another)
        and strips str/bytes subclasses so subsequent operations cannot invoke overridden hooks.
        """
        if allow_fd and isinstance(path, int) and not isinstance(path, bool):
            return path
        if type(path) is str:
            res = path
        elif type(path) is bytes:
            res = path
        elif isinstance(path, str):
            res = str.__str__(path)
        elif isinstance(path, bytes):
            res = bytes.__getitem__(path, slice(None))
        else:
            converted = os.fspath(path)
            if type(converted) is str or type(converted) is bytes:
                res = converted
            elif isinstance(converted, str):
                res = str.__str__(converted)
            elif isinstance(converted, bytes):
                res = bytes.__getitem__(converted, slice(None))
            else:
                raise TypeError(
                    f"expected str, bytes or os.PathLike object, not {type(converted).__name__}"
                )
        if (isinstance(res, str) and "\x00" in res) or (isinstance(res, bytes) and b"\x00" in res):
            raise ValueError("embedded null byte")
        return res

    _orig_os_open = os.open
    def _tracked_os_open(path, flags, mode=0o777, *, dir_fd=None):
        p_raw = _coerce_path_once(path)
        if getattr(_in_monitor, "active", False):
            return _orig_os_open(p_raw, flags, mode, dir_fd=dir_fd) if dir_fd is not None else _orig_os_open(p_raw, flags, mode)
        was = _enter_monitor()
        try:
            resolved = _resolve_dir_fd(p_raw, dir_fd) if dir_fd is not None else p_raw
            if dir_fd is not None:
                _emit_path(resolved, "write" if (flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)) else "read", op="dir_fd")
            resolved_norm = _norm_safe(os.fsdecode(resolved)) if isinstance(resolved, (str, bytes)) else None
        finally:
            _exit_monitor(was)
        fd_out = _orig_os_open(p_raw, flags, mode, dir_fd=dir_fd) if dir_fd is not None else _orig_os_open(p_raw, flags, mode)
        if isinstance(fd_out, int) and resolved_norm is not None and len(_fd_paths) < 4096:
            _fd_paths[fd_out] = resolved_norm
        return fd_out

    _orig_os_close = os.close
    def _tracked_os_close(fd):
        if _is_ipc_fd(fd):
            _block_ipc_fd_tamper("close", fd)
        _fd_paths.pop(fd, None)
        return _orig_os_close(fd)

    _orig_os_dup = getattr(os, "dup", None)
    def _tracked_os_dup(fd):
        if _orig_os_dup is None:
            raise NotImplementedError("os.dup unavailable")
        if _is_ipc_fd(fd):
            _block_ipc_fd_tamper("dup", fd)
        new_fd = _orig_os_dup(fd)
        if isinstance(fd, int) and fd in _fd_paths and isinstance(new_fd, int) and len(_fd_paths) < 4096:
            _fd_paths[new_fd] = _fd_paths[fd]
        return new_fd

    _orig_os_dup2 = getattr(os, "dup2", None)
    def _tracked_os_dup2(fd, fd2, inheritable=True):
        if _orig_os_dup2 is None:
            raise NotImplementedError("os.dup2 unavailable")
        if _is_ipc_fd(fd) or _is_ipc_fd(fd2):
            _block_ipc_fd_tamper("dup2", fd2 if _is_ipc_fd(fd2) else fd)
        new_fd = _orig_os_dup2(fd, fd2, inheritable=inheritable)
        if isinstance(fd2, int):
            if isinstance(fd, int) and fd in _fd_paths:
                _fd_paths[fd2] = _fd_paths[fd]
            else:
                _fd_paths.pop(fd2, None)
        return new_fd

    _orig_os_dup3 = getattr(os, "dup3", None)
    def _tracked_os_dup3(fd, fd2, flags):
        if _orig_os_dup3 is None:
            raise NotImplementedError("os.dup3 unavailable")
        if _is_ipc_fd(fd) or _is_ipc_fd(fd2):
            _block_ipc_fd_tamper("dup3", fd2 if _is_ipc_fd(fd2) else fd)
        new_fd = _orig_os_dup3(fd, fd2, flags)
        if isinstance(fd2, int):
            if isinstance(fd, int) and fd in _fd_paths:
                _fd_paths[fd2] = _fd_paths[fd]
            else:
                _fd_paths.pop(fd2, None)
        return new_fd

    _orig_os_unlink = os.unlink
    def _tracked_os_unlink(path, *, dir_fd=None):
        p_raw = _coerce_path_once(path)
        if getattr(_in_monitor, "active", False):
            return _orig_os_unlink(p_raw, dir_fd=dir_fd) if dir_fd is not None else _orig_os_unlink(p_raw)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_unlink(p_raw, dir_fd=dir_fd)
        return _orig_os_unlink(p_raw)

    _orig_os_chmod = os.chmod
    def _tracked_os_chmod(path, mode, *, dir_fd=None, follow_symlinks=True):
        p_raw = _coerce_path_once(path, allow_fd=True)
        if getattr(_in_monitor, "active", False):
            if dir_fd is not None:
                return _orig_os_chmod(p_raw, mode, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
            return _orig_os_chmod(p_raw, mode, follow_symlinks=follow_symlinks) if not follow_symlinks else _orig_os_chmod(p_raw, mode)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_chmod(p_raw, mode, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if not follow_symlinks:
            return _orig_os_chmod(p_raw, mode, follow_symlinks=follow_symlinks)
        return _orig_os_chmod(p_raw, mode)

    _orig_os_rename = os.rename
    def _tracked_os_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        src_raw = _coerce_path_once(src)
        dst_raw = _coerce_path_once(dst)
        if getattr(_in_monitor, "active", False):
            return _orig_os_rename(src_raw, dst_raw, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd) if (src_dir_fd is not None or dst_dir_fd is not None) else _orig_os_rename(src_raw, dst_raw)
        if src_dir_fd is not None or dst_dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(src_raw, src_dir_fd), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(dst_raw, dst_dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_rename(src_raw, dst_raw, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        return _orig_os_rename(src_raw, dst_raw)

    _orig_os_replace = os.replace
    def _tracked_os_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        src_raw = _coerce_path_once(src)
        dst_raw = _coerce_path_once(dst)
        if getattr(_in_monitor, "active", False):
            return _orig_os_replace(src_raw, dst_raw, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd) if (src_dir_fd is not None or dst_dir_fd is not None) else _orig_os_replace(src_raw, dst_raw)
        if src_dir_fd is not None or dst_dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(src_raw, src_dir_fd), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(dst_raw, dst_dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_replace(src_raw, dst_raw, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        return _orig_os_replace(src_raw, dst_raw)

    _orig_os_link = os.link
    def _tracked_os_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
        src_raw = _coerce_path_once(src)
        dst_raw = _coerce_path_once(dst)
        if getattr(_in_monitor, "active", False):
            if src_dir_fd is not None or dst_dir_fd is not None:
                return _orig_os_link(src_raw, dst_raw, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks)
            return _orig_os_link(src_raw, dst_raw, follow_symlinks=follow_symlinks) if not follow_symlinks else _orig_os_link(src_raw, dst_raw)
        if src_dir_fd is not None or dst_dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(src_raw, src_dir_fd), "read", op="dir_fd")
                _emit_path(_resolve_dir_fd(dst_raw, dst_dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_link(src_raw, dst_raw, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks)
        if not follow_symlinks:
            return _orig_os_link(src_raw, dst_raw, follow_symlinks=follow_symlinks)
        return _orig_os_link(src_raw, dst_raw)

    _orig_os_symlink = os.symlink
    def _tracked_os_symlink(src, dst, target_is_directory=False, *, dir_fd=None):
        src_raw = _coerce_path_once(src)
        dst_raw = _coerce_path_once(dst)
        if getattr(_in_monitor, "active", False):
            return _orig_os_symlink(src_raw, dst_raw, target_is_directory=target_is_directory, dir_fd=dir_fd) if dir_fd is not None else _orig_os_symlink(src_raw, dst_raw, target_is_directory=target_is_directory)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                dst_resolved = _resolve_dir_fd(dst_raw, dir_fd)
                src_resolved = _resolve_dir_fd(src_raw, dir_fd) if not os.path.isabs(os.fsdecode(src_raw)) else src_raw
                _emit_path(src_resolved, "read", op="dir_fd")
                _emit_path(dst_resolved, "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_symlink(src_raw, dst_raw, target_is_directory=target_is_directory, dir_fd=dir_fd)
        return _orig_os_symlink(src_raw, dst_raw, target_is_directory=target_is_directory)

    _orig_os_stat = os.stat
    def _tracked_os_stat(path, *, dir_fd=None, follow_symlinks=True):
        p_raw = _coerce_path_once(path, allow_fd=True)
        if getattr(_in_monitor, "active", False):
            if dir_fd is not None:
                return _orig_os_stat(p_raw, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
            return _orig_os_stat(p_raw, follow_symlinks=follow_symlinks) if not follow_symlinks else _orig_os_stat(p_raw)
        was = _enter_monitor()
        try:
            if isinstance(p_raw, int) or dir_fd is not None:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "read", op="dir_fd")
            else:
                p_norm = _norm_safe(os.fsdecode(p_raw))
                if p_norm not in (base_norm, data_dir_norm) and not _is_python_lib_path(p_norm, python_dirs):
                    _emit_path(p_raw, "read", op="os.stat")
        finally:
            _exit_monitor(was)
        if dir_fd is not None:
            return _orig_os_stat(p_raw, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if not follow_symlinks:
            return _orig_os_stat(p_raw, follow_symlinks=follow_symlinks)
        return _orig_os_stat(p_raw)

    _orig_os_lstat = os.lstat
    def _tracked_os_lstat(path, *, dir_fd=None):
        p_raw = _coerce_path_once(path, allow_fd=True)
        if getattr(_in_monitor, "active", False):
            return _orig_os_lstat(p_raw, dir_fd=dir_fd) if dir_fd is not None else _orig_os_lstat(p_raw)
        was = _enter_monitor()
        try:
            if isinstance(p_raw, int) or dir_fd is not None:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "read", op="dir_fd")
            else:
                p_norm = _norm_safe(os.fsdecode(p_raw))
                if p_norm not in (base_norm, data_dir_norm) and not _is_python_lib_path(p_norm, python_dirs):
                    _emit_path(p_raw, "read", op="os.lstat")
        finally:
            _exit_monitor(was)
        return _orig_os_lstat(p_raw, dir_fd=dir_fd) if dir_fd is not None else _orig_os_lstat(p_raw)

    _orig_os_mkdir = os.mkdir
    def _tracked_os_mkdir(path, mode=0o777, *, dir_fd=None):
        p_raw = _coerce_path_once(path)
        if getattr(_in_monitor, "active", False):
            return _orig_os_mkdir(p_raw, mode, dir_fd=dir_fd) if dir_fd is not None else _orig_os_mkdir(p_raw, mode)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_mkdir(p_raw, mode, dir_fd=dir_fd)
        return _orig_os_mkdir(p_raw, mode)

    _orig_os_rmdir = os.rmdir
    def _tracked_os_rmdir(path, *, dir_fd=None):
        p_raw = _coerce_path_once(path)
        if getattr(_in_monitor, "active", False):
            return _orig_os_rmdir(p_raw, dir_fd=dir_fd) if dir_fd is not None else _orig_os_rmdir(p_raw)
        if dir_fd is not None:
            was = _enter_monitor()
            try:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "write", op="dir_fd")
            finally:
                _exit_monitor(was)
            return _orig_os_rmdir(p_raw, dir_fd=dir_fd)
        return _orig_os_rmdir(p_raw)

    def _tracked_os_readlink(path, *, dir_fd=None):
        if _orig_os_readlink is None:
            raise NotImplementedError("os.readlink unavailable")
        p_raw = _coerce_path_once(path)
        if getattr(_in_monitor, "active", False):
            return _orig_os_readlink(p_raw, dir_fd=dir_fd) if dir_fd is not None else _orig_os_readlink(p_raw)
        was = _enter_monitor()
        try:
            if dir_fd is not None:
                _emit_path(_resolve_dir_fd(p_raw, dir_fd), "read", op="dir_fd")
            else:
                p_norm = _norm_safe(os.fsdecode(p_raw))
                if p_norm != base_norm and not _is_python_lib_path(p_norm, python_dirs):
                    _emit_path(p_raw, "read", op="os.readlink")
        finally:
            _exit_monitor(was)
        return _orig_os_readlink(p_raw, dir_fd=dir_fd) if dir_fd is not None else _orig_os_readlink(p_raw)

    _os_patches = {
        "open": _tracked_os_open,
        "close": _tracked_os_close,
        "dup": _tracked_os_dup,
        "dup2": _tracked_os_dup2,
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
    if _orig_os_dup3 is not None:
        _os_patches["dup3"] = _tracked_os_dup3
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

    class _MonitorHandle:
        def finalize(self):
            _finalize_ipc()

    return _MonitorHandle()
