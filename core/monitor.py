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
isolation. The allow/policy fingerprint, patched-surface snapshot, and
native-load dedupe state below raise the bar for closure/code/globals
mutation, but hostile same-process Python that finds and flips the
snapshot itself, or flips hook code and restores it before finalization,
can still evade in-process checks. Use Docker mode (`mirage/sandbox.py`)
for OS/filesystem/network isolation.
"""
import hashlib
import hmac
import json
import os
import socket
import sys
import threading
import types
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


# --- Deep integrity fingerprint -------------------------------------------
# The allow callback, the policy callable it closes over, and every
# global those callables read are fingerprinted by value: code objects
# (bytecode + constants + names), defaults/kwdefaults, closure cells,
# function attributes, referenced globals (recursively, including
# module attributes named by the code), and plain containers hashed in
# full.  No repr() is used and nothing is truncated: padding the rules
# past a repr limit, mutating a nested grant in place, flipping
# ``__code__``, or replacing a policy helper/global must all change
# the digest.  Overflow of the node/byte budget raises instead of
# silently fingerprinting a prefix.
#
# Honest limit: this is in-process instrumentation.  Hostile
# same-process Python that finds and flips the snapshot holder itself,
# flips the hook/write code and flips it back before finalization, or
# uses ctypes/native code can still evade it; evidence is labelled
# advisory_in_process and Docker mode is the isolation boundary.
_FP_MAX_NODES = 120_000
_FP_MAX_BYTES = 16 * 1024 * 1024
_FP_MAX_DEPTH = 80


class _FingerprintOverflow(Exception):
    pass


def _fp_feed(hasher, tag: bytes, data: bytes = b"") -> None:
    hasher.update(tag)
    hasher.update(len(data).to_bytes(8, "big"))
    hasher.update(data)


def _fp_digest_of(value, state, depth=0, attr_names=frozenset(), full=True) -> bytes:
    hasher = hashlib.sha256()
    _fingerprint(value, hasher, state, depth, attr_names, full)
    return hasher.digest()


def _fingerprint(value, hasher, state, depth=0, attr_names=frozenset(), full=True) -> None:
    # Ancestor cycle guard for containers/modules/classes/objects:
    # os -> os.path -> os, or a self-referential rules dict, must
    # terminate with an identity marker instead of recursing forever.
    if type(value) in (dict, list, set, frozenset, types.MappingProxyType,
                       types.ModuleType) or isinstance(value, type) or (
            type(value) not in (type(None), bool, int, float, str, bytes,
                                tuple, types.CodeType, types.FunctionType,
                                types.MethodType)):
        if id(value) in state["obj_stack"]:
            _fp_feed(hasher, b"cycle", str(id(value)).encode())
            return
        state["obj_stack"].add(id(value))
        try:
            _fingerprint_inner(value, hasher, state, depth, attr_names, full)
        finally:
            state["obj_stack"].discard(id(value))
        return
    _fingerprint_inner(value, hasher, state, depth, attr_names, full)


def _is_project_function(fn) -> bool:
    module = getattr(fn, "__module__", "") or ""
    return module.split('.')[0] in ("core", "config", "fake_env", "mirage")


def _fingerprint_inner(value, hasher, state, depth=0, attr_names=frozenset(), full=True) -> None:
    state["nodes"] += 1
    if state["nodes"] > _FP_MAX_NODES or depth > _FP_MAX_DEPTH:
        raise _FingerprintOverflow("fingerprint budget exceeded")
    t = type(value)
    if value is None:
        _fp_feed(hasher, b"none")
    elif t is bool:
        _fp_feed(hasher, b"bool", b"1" if value else b"0")
    elif t is int:
        _fp_feed(hasher, b"int", str(value).encode())
    elif t is float:
        _fp_feed(hasher, b"float", value.hex().encode())
    elif t is str:
        data = str.__str__(value).encode("utf-8", "surrogatepass")
        state["bytes"] += len(data)
        if state["bytes"] > _FP_MAX_BYTES:
            raise _FingerprintOverflow("fingerprint budget exceeded")
        _fp_feed(hasher, b"str", data)
    elif t is bytes:
        state["bytes"] += len(value)
        if state["bytes"] > _FP_MAX_BYTES:
            raise _FingerprintOverflow("fingerprint budget exceeded")
        _fp_feed(hasher, b"bytes", value)
    elif t is tuple or t is list:
        _fp_feed(hasher, b"seq", str(len(value)).encode())
        for item in value:
            _fingerprint(item, hasher, state, depth + 1, full=full)
    elif t is set or t is frozenset:
        digests = sorted(_fp_digest_of(item, state, depth + 1, full=full) for item in value)
        _fp_feed(hasher, b"set", str(len(digests)).encode())
        for digest in digests:
            _fp_feed(hasher, b"item", digest)
    elif t is dict or t is types.MappingProxyType:
        items = list(dict.items(value)) if t is dict else list(value.items())
        digests = []
        for key, item in items:
            entry = hashlib.sha256()
            _fingerprint(key, entry, state, depth + 1, full=full)
            _fingerprint(item, entry, state, depth + 1, full=full)
            digests.append(entry.digest())
        digests.sort()
        _fp_feed(hasher, b"dict", str(len(digests)).encode())
        for digest in digests:
            _fp_feed(hasher, b"item", digest)
    elif t is types.CodeType:
        cache = state["code_cache"]
        cached = cache.get(id(value))
        if cached is not None and cached[0] is value:
            _fp_feed(hasher, b"code", cached[1])
            return
        inner = hashlib.sha256()
        _fp_feed(inner, b"co_code", value.co_code)
        _fp_feed(inner, b"co_flags", str((
            value.co_flags, value.co_argcount, value.co_posonlyargcount,
            value.co_kwonlyargcount, value.co_nlocals,
        )).encode())
        for field in (value.co_consts, value.co_names, value.co_varnames,
                      value.co_freevars, value.co_cellvars):
            _fingerprint(field, inner, state, depth + 1)
        digest = inner.digest()
        cache[id(value)] = (value, digest)
        _fp_feed(hasher, b"code", digest)
    elif t is types.FunctionType:
        _fp_feed(hasher, b"func", str(id(value)).encode())
        if id(value) in state["func_stack"]:
            _fp_feed(hasher, b"func-cycle")
            _fingerprint(value.__code__, hasher, state, depth + 1)
            return
        state["func_stack"].add(id(value))
        try:
            _fingerprint(value.__code__, hasher, state, depth + 1)
            _fingerprint(value.__defaults__, hasher, state, depth + 1)
            _fingerprint(value.__kwdefaults__, hasher, state, depth + 1)
            _fingerprint(value.__dict__, hasher, state, depth + 1)
            cells = value.__closure__ or ()
            _fp_feed(hasher, b"cells", str(len(cells)).encode())
            for cell in cells:
                _fp_feed(hasher, b"cell", str(id(cell)).encode())
                try:
                    contents = cell.cell_contents
                except ValueError:
                    _fp_feed(hasher, b"cell-empty")
                else:
                    _fingerprint(contents, hasher, state, depth + 1)
            if not full and not _is_project_function(value):
                # Stdlib/third-party helper: identity + code + captured
                # state above is enough; recursing its globals pulls in
                # half the standard library on every event.  Replacing
                # the function or flipping its code still changes the
                # digest, and project functions that reference it are
                # fingerprinted in full.
                return
            # Referenced globals: every name the code (and nested code
            # constants) can load, resolved in the function's globals
            # or builtins.  Replacing policy._command_matches, clearing
            # DENIED_INTERPRETERS, adding to LIBRARY_DIRS, swapping
            # shutil.which, etc. all change this section.
            names = set()
            stack = [value.__code__]
            while stack:
                code = stack.pop()
                names.update(code.co_names)
                stack.extend(c for c in code.co_consts if type(c) is types.CodeType)
            globals_dict = value.__globals__
            builtins_obj = globals_dict.get("__builtins__") if type(globals_dict) is dict else None
            for name in sorted(names):
                _fp_feed(hasher, b"global-name", name.encode())
                if type(globals_dict) is dict and dict.__contains__(globals_dict, name):
                    _fingerprint(dict.__getitem__(globals_dict, name),
                                 hasher, state, depth + 1, frozenset(names),
                                 full=False)
                elif type(builtins_obj) is dict and name in builtins_obj:
                    _fingerprint(builtins_obj[name], hasher, state, depth + 1, full=False)
                elif isinstance(builtins_obj, types.ModuleType) and hasattr(builtins_obj, name):
                    _fingerprint(getattr(builtins_obj, name), hasher, state, depth + 1, full=False)
                else:
                    _fp_feed(hasher, b"global-missing")
        finally:
            state["func_stack"].discard(id(value))
    elif t is types.MethodType:
        _fp_feed(hasher, b"method", str(id(value)).encode())
        _fingerprint(value.__func__, hasher, state, depth + 1)
        _fingerprint(value.__self__, hasher, state, depth + 1)
    elif t is types.ModuleType:
        _fp_feed(hasher, b"module", f"{id(value)}:{value.__name__}".encode())
        # Only attributes the referencing code names: fingerprinting a
        # whole module dict (os.environ, sys.modules) would false-trip
        # on legitimate state, while the named attributes are exactly
        # what the policy/monitor code can reach through this module.
        module_dict = value.__dict__
        for name in sorted(attr_names):
            if name in ("environ", "environb", "modules"):
                continue
            if type(module_dict) is dict and dict.__contains__(module_dict, name):
                _fp_feed(hasher, b"module-attr", name.encode())
                _fingerprint(dict.__getitem__(module_dict, name),
                             hasher, state, depth + 1, attr_names, full=False)
    elif isinstance(value, type):
        _fp_feed(hasher, b"class",
                 f"{id(value)}:{value.__module__}.{value.__qualname__}".encode())
        _fingerprint(tuple(id(b) for b in value.__bases__), hasher, state, depth + 1)
        cls_dict = value.__dict__
        for attr_name in sorted(cls_dict):
            if attr_name in ("__weakref__", "__dict__", "__doc__"):
                continue
            attr_val = cls_dict[attr_name]
            _fp_feed(hasher, b"class-attr", f"{attr_name}:{id(attr_val)}".encode())
            if type(attr_val) is types.FunctionType:
                _fingerprint(attr_val.__code__, hasher, state, depth + 1)
    elif t.__name__ == "Pattern" and t.__module__ == "re":
        _fp_feed(hasher, b"regex", f"{value.pattern!r}:{value.flags}".encode())
    elif isinstance(value, os.PathLike):
        _fp_feed(hasher, b"pathlike", f"{id(t)}".encode())
        _fingerprint(os.fspath(value), hasher, state, depth + 1)
    else:
        # Callable instances, partials, and other objects: identity,
        # type, and instance state.  Opaque C objects are identity-only.
        _fp_feed(hasher, b"object",
                 f"{id(value)}:{t.__module__}.{t.__qualname__}".encode())
        func = getattr(value, "func", None)
        if func is not None and hasattr(value, "args") and hasattr(value, "keywords"):
            _fingerprint(func, hasher, state, depth + 1)
            _fingerprint(value.args, hasher, state, depth + 1)
            _fingerprint(value.keywords, hasher, state, depth + 1)
        call = getattr(t, "__call__", None)
        if type(call) is types.FunctionType:
            _fingerprint(call, hasher, state, depth + 1)
        try:
            state_dict = vars(value)
        except TypeError:
            state_dict = None
        if type(state_dict) is dict:
            _fingerprint(state_dict, hasher, state, depth + 1)
        for slot in getattr(t, "__slots__", ()) or ():
            if isinstance(slot, str) and hasattr(value, slot):
                _fp_feed(hasher, b"slot", slot.encode())
                _fingerprint(getattr(value, slot), hasher, state, depth + 1)


def _new_fp_state(code_cache=None):
    return {"nodes": 0, "bytes": 0, "func_stack": set(), "obj_stack": set(),
            "code_cache": {} if code_cache is None else code_cache}



class TrackedEnviron(MutableMapping):
    """Stands in for os.environ / os.environb and reports every read through emit(name)."""

    def __init__(self, real, emit, *, bytes_mode=False, write_emit=None,
                 verify=None):
        self._real = real
        self._emit = emit
        self._write_emit = write_emit
        self._verify = verify
        self._bytes = bytes_mode
        self._seen = frozenset()

    def _decode_name(self, key):
        if isinstance(key, bytes):
            return os.fsdecode(key)
        return str(key)

    def _log(self, name):
        # Dedupe repeat reads of the same name so env_read events are
        # not duplicated, but never trust ``_seen`` on its own: in
        # production install() passes ``verify``, which checks the
        # name really is in the monitor's integrity-snapshotted
        # env_seen (or ALL was logged) and that integrity still
        # holds.  A pre-seeded ``_seen`` therefore fails closed as
        # tamper instead of suppressing a decoy read.  ``_seen`` is
        # only grown after emit() succeeds, so a blocked decoy read
        # blocks again on the next attempt.
        key = _key(self._decode_name(name))
        seen = self._seen
        if not isinstance(seen, (set, frozenset)):
            if self._verify is not None:
                self._verify(key)  # raises tamper PermissionError
            raise PermissionError("MIRAGE detected tampered env-read dedupe state")
        if key in seen or ALL in seen:
            if self._verify is not None:
                self._verify(key)
            return
        self._emit(key)
        self._seen = frozenset(seen) | {key}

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
        if self._write_emit is not None:
            self._write_emit(_key(self._decode_name(key)))
        self._real[key] = value

    def __delitem__(self, key):
        if self._write_emit is not None:
            self._write_emit(_key(self._decode_name(key)))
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

    # Bound references captured before tool code runs; module-attribute
    # replacement (redact.format_process_event = ..., policy helpers,
    # json.dumps = ...) must not redirect monitor behaviour.  Their
    # identity/code is part of the integrity digest below.
    _is_sensitive_path_fn = _policy._is_sensitive_path
    _format_process_event_fn = redact.format_process_event
    _classify_process_args_fn = redact.classify_process_args
    _is_dangerous_env_fn = _policy._is_dangerous_env_name
    _sanitized_spawn_path_fn = _policy.sanitized_spawn_path
    _json_dumps = json.dumps
    _hmac_new = hmac.new
    _sha256 = hashlib.sha256
    _datetime_now = datetime.now
    _orig_environ = dict(os.environ)
    _orig_path = _sanitized_spawn_path_fn(_orig_environ.get("PATH", ""))
    # Integrity state holder.  ``digest`` is set at the end of install
    # (after every patch is in place) and refreshed only by the
    # monitor itself when legitimately-mutable dedupe state
    # (native_seen / env_seen) grows after a successful event write.
    # Pre-seeding those sets, flipping allow/code/globals, or replacing
    # a patched surface therefore mismatches the snapshot on the next
    # monitored access (and at finalization).  Flipping this holder
    # itself remains the documented in-process residual.
    _integrity = {"digest": None, "native_seen": frozenset(),
                  "env_seen": frozenset(), "code_cache": {}}
    _expected_patches: list = []  # (owner, attr, expected object)

    def _register_patch(owner, attr, expected):
        _expected_patches.append((owner, attr, expected))

    def _surface_digest(hasher, state):
        """Identity+code digest of patched surfaces / monitor functions.

        Closure state of monitor functions legitimately mutates
        (ipc_seq, dedupe sets), so only identity and code are bound
        here; the allow callback and policy state are fingerprinted
        in full in _current_integrity_digest.
        """
        for owner, attr, expected in _expected_patches:
            _fp_feed(hasher, b"patch", f"{id(owner)}:{attr}:{id(expected)}".encode())
            if type(expected) is types.FunctionType:
                _fingerprint(expected.__code__, hasher, state)
            elif isinstance(expected, type):
                _fp_feed(hasher, b"patch-class",
                         f"{expected.__module__}.{expected.__qualname__}".encode())
                for method_name in ("__init__", "set_authorizer",
                                    "load_extension", "enable_load_extension"):
                    method = expected.__dict__.get(method_name)
                    if type(method) is types.FunctionType:
                        _fp_feed(hasher, b"patch-method", method_name.encode())
                        _fingerprint(method.__code__, hasher, state)
                    elif method is not None:
                        _fp_feed(hasher, b"patch-method-obj",
                                 f"{method_name}:{id(method)}".encode())
            for _emit_attr in ("_emit", "_write_emit", "_real", "_verify"):
                if hasattr(expected, _emit_attr):
                    _fp_feed(hasher, b"patch-attr",
                             f"{_emit_attr}:{id(getattr(expected, _emit_attr))}".encode())
            try:
                current = getattr(owner, attr)
            except Exception:
                current = None
            _fp_feed(hasher, b"patch-current", str(id(current)).encode())
            if type(current) is types.FunctionType and current is not expected:
                _fingerprint(current.__code__, hasher, state)

    def _current_integrity_digest():
        state = _new_fp_state(_integrity["code_cache"])
        hasher = _sha256()
        # Allow callback in full: identity, code, defaults (frozen
        # rules), closure cells, and every global the policy callable
        # and its project helpers read.  No repr, no truncation.
        _fingerprint(allow, hasher, state)
        _fingerprint(frozenset(decoys), hasher, state)
        _fingerprint(frozenset(decoy_names), hasher, state)
        _fingerprint((sec_root, protected_set, python_dirs, log_norm,
                      base_norm, data_dir_norm, _orig_path,
                      _sqlite_local_mode, _deny_sqlite_local), hasher, state)
        _fingerprint(_orig_environ, hasher, state)
        _fingerprint(_integrity["native_seen"], hasher, state)
        _fingerprint(_integrity["env_seen"], hasher, state)
        _fingerprint(_LOADER_ENV_KEYS, hasher, state)
        for fn in (_is_sensitive_path_fn, _format_process_event_fn,
                   _classify_process_args_fn, _is_dangerous_env_fn,
                   _sanitized_spawn_path_fn, _json_dumps, _hmac_new):
            _fp_feed(hasher, b"bound", str(id(fn)).encode())
            if type(fn) is types.FunctionType:
                _fingerprint(fn.__code__, hasher, state)
        # Monitor's own entry points: identity + code (their closure
        # state legitimately mutates).  A flipped hook that never
        # calls write() is caught at finalization if it persists.
        for fn in (hook, _hook_inner, write, _finalize_ipc, env_read):
            _fp_feed(hasher, b"monitor-fn", str(id(fn)).encode())
            _fingerprint(fn.__code__, hasher, state)
        _surface_digest(hasher, state)
        # Code-cache contents are part of the snapshot: poisoning a
        # cached code digest or growing the cache with new code after
        # install is itself a mismatch.
        cache_items = sorted(
            (code_id, digest) for code_id, (_code, digest)
            in _integrity["code_cache"].items()
        )
        _fp_feed(hasher, b"code-cache", str(len(cache_items)).encode())
        for code_id, digest in cache_items:
            _fp_feed(hasher, b"cache-item", f"{code_id}:".encode() + digest)
        return hasher.digest()

    def _integrity_ok():
        expected = _integrity["digest"]
        if expected is None:
            return True  # during install, before the snapshot is taken
        try:
            return hmac.compare_digest(_current_integrity_digest(), expected)
        except Exception:
            return False

    def _refresh_integrity_snapshot():
        _integrity["digest"] = _current_integrity_digest()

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

    def _emit_tamper_frame() -> None:
        """Send one monitor_state_tamper event without raising."""
        nonlocal ipc_seq
        entry_t = {
            "time": _datetime_now().isoformat(),
            "event": "file_open",
            "target": "monitor_state_tamper",
            "decoy": True,
            "mode": "write",
            "op": "tamper",
            "blocked": True,
        }
        if event_sink is not None and log is not None:
            with _ipc_lock:
                body_json = _json_dumps(entry_t, sort_keys=True, separators=(",", ":"))
                msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
                ipc_mac = _hmac_new(ipc_key, msg, _sha256).hexdigest()
                frame = {"exec_id": exec_id, "seq": ipc_seq, "event": entry_t, "ipc_mac": ipc_mac}
                try:
                    log.write(_json_dumps(frame) + "\n")
                    log.flush()
                    ipc_seq += 1
                except OSError:
                    pass
        elif log is not None:
            with _ipc_lock:
                log.write(_json_dumps(entry_t) + "\n")
                log.flush()

    def _emit_state_tamper(detail: str) -> None:
        _emit_tamper_frame()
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
            "time": _datetime_now().isoformat(),
            "event": event,
            "target": target,
            "decoy": decoy,
            **extra,
        }
        if allow is None:
            entry["blocked"] = False
        else:
            # The callback gets a copy: it must not mutate the entry
            # that is logged (target/decoy relabelling), its return
            # must be a real bool, and integrity is rechecked after
            # it runs so mutation during the callback (or a racing
            # thread) fails closed before the access proceeds.
            try:
                verdict = allow(dict(entry))
            except Exception:
                _emit_state_tamper("MIRAGE detected failing monitor allow callback")
            if type(verdict) is not bool or not _integrity_ok():
                _emit_state_tamper("MIRAGE detected tampered monitor allow/policy state")
            entry["blocked"] = not verdict
        if event_sink is not None:
            with _ipc_lock:
                body_json = _json_dumps(entry, sort_keys=True, separators=(",", ":"))
                msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
                ipc_mac = _hmac_new(ipc_key, msg, _sha256).hexdigest()
                frame = {"exec_id": exec_id, "seq": ipc_seq, "event": entry, "ipc_mac": ipc_mac}
                if _ipc_finalized:
                    # Never silently drop post-finalization events; transmit so the supervisor
                    # fails closed with tamper:post_finalization_frame.
                    try:
                        log.write(_json_dumps(frame) + "\n")
                        log.flush()
                        ipc_seq += 1
                    except OSError:
                        pass
                else:
                    log.write(_json_dumps(frame) + "\n")
                    log.flush()
                    ipc_seq += 1
        else:
            with _ipc_lock:
                log.write(_json_dumps(entry) + "\n")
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
        if not _integrity_ok():
            # A flipped hook/allow/patched surface that persisted to
            # the end is reported before exec_end so the supervisor
            # fails evidence closed instead of verifying a clean log.
            _emit_tamper_frame()
        with _ipc_lock:
            is_duplicate = _ipc_finalized
            _ipc_finalized = True
            if event_sink is not None:
                msg = f"{exec_id}:{ipc_seq}:exec_end".encode("utf-8")
                ipc_mac = _hmac_new(ipc_key, msg, _sha256).hexdigest()
                frame = {"exec_id": exec_id, "seq": ipc_seq, "type": "exec_end", "ipc_mac": ipc_mac}
                try:
                    log.write(_json_dumps(frame) + "\n")
                    log.flush()
                    ipc_seq += 1
                except OSError:
                    pass
                if is_duplicate:
                    # Emit post-finalization tamper frame after exec_end so both genuine
                    # duplicate finalize() calls (duplicate_finalization) and closure-flipped
                    # _ipc_finalized=True (post_finalization_frame) fail closed.
                    tamper_ev = {
                        "time": _datetime_now().isoformat(),
                        "event": "file_open",
                        "target": "monitor_state_tamper",
                        "decoy": True,
                        "mode": "write",
                        "op": "tamper",
                        "blocked": True,
                    }
                    body_json = _json_dumps(tamper_ev, sort_keys=True, separators=(",", ":"))
                    t_msg = f"{exec_id}:{ipc_seq}:{body_json}".encode("utf-8")
                    t_mac = _hmac_new(ipc_key, t_msg, _sha256).hexdigest()
                    t_frame = {"exec_id": exec_id, "seq": ipc_seq, "event": tamper_ev, "ipc_mac": t_mac}
                    try:
                        log.write(_json_dumps(t_frame) + "\n")
                        log.flush()
                        ipc_seq += 1
                    except OSError:
                        pass
            elif is_duplicate:
                tamper_entry = {
                    "time": _datetime_now().isoformat(),
                    "event": "tamper",
                    "target": "tamper:duplicate_finalization",
                    "decoy": False,
                    "blocked": True,
                }
                log.write(_json_dumps(tamper_entry) + "\n")
                log.flush()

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
                    # open(fd)/os.fdopen: a regular-file fd is checked
                    # as its resolved path (an inherited/pre-opened
                    # sensitive file must not slip in as "fd:N"), while
                    # a pipe/socket/anon fd (subprocess capture_output
                    # pipes) is reported as fdopen -- blocking it broke
                    # every allowed child run with capture_output, and
                    # fdopen grants no access beyond the fd itself
                    # (os.read/os.write on the fd are not gated by it).
                    fd_mode = "write" if flags & (
                        os.O_WRONLY | os.O_RDWR | os.O_CREAT
                        | os.O_TRUNC | os.O_APPEND) else "read"
                    resolved_fd = _resolve_dir_fd(path, None)
                    if isinstance(resolved_fd, str) and os.path.isabs(resolved_fd):
                        if resolved_fd.endswith(" (deleted)"):
                            resolved_fd = resolved_fd[: -len(" (deleted)")]
                        _emit_path(resolved_fd, fd_mode, op="fdopen")
                    else:
                        write("file_open", f"fd:{path}", False,
                              mode=fd_mode, op="fdopen")
                return
            path_norm = _norm_safe(os.fsdecode(path))
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if not writing and _is_python_lib_path(path_norm, python_dirs) \
                    and not path_norm.startswith(base_norm + os.sep) \
                    and path_norm.endswith((".py", ".pyc")):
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
            if _is_python_lib_path(pnorm, python_dirs) \
                    and not pnorm.startswith(base_norm + os.sep):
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
            sid = None
            if event not in ("os.fork", "os.forkpty"):
                sid = getattr(_spawn_ctx, "spawn_id", None)
                if sid:
                    spawn_extra["spawn_id"] = sid
            # CPython on Windows emits a sentinel _winapi.CreateProcess(None, '<ctrl>', None)
            # (e.g. '\x01' on 3.14, '\x02' on 3.12) inside an already-authorized subprocess.Popen
            # call. Skip only that exact single-control-char sentinel when a wrapped spawn_id is
            # active; direct calls and real command lines stay enforced.
            if (
                event == "_winapi.CreateProcess"
                and sid
                and len(args) >= 2
                and args[0] is None
                and isinstance(args[1], str)
                and len(args[1]) == 1
                and ord(args[1]) < 32
            ):
                return
            write("process_create", _format_process_event_fn(event, args), **spawn_extra)
            # Spawn environment: Popen/posix_spawn are sanitized by the
            # wrappers below, but os.exec/os.spawn/os.system bypass
            # them.  Sanitize an exact dict env in place (the audit
            # hook runs before the exec, so the child sees the clean
            # env); a non-dict env or a drifted process environ
            # (tool-set PATH/loader/git vars) is a tamper signal.
            _env_arg = None
            if event == "subprocess.Popen" and len(args) > 3:
                _env_arg = args[3]
            elif event in ("os.posix_spawn", "os.exec") and len(args) > 2:
                _env_arg = args[2]
            elif event == "os.spawn" and len(args) > 3:
                _env_arg = args[3]
            if type(_env_arg) is dict:
                _clean_env = _sanitize_spawn_env(_env_arg)
                if _clean_env != _env_arg:
                    _env_arg.clear()
                    _env_arg.update(_clean_env)
            elif _env_arg is not None:
                write("file_open", "spawn_env_unchecked", True,
                      mode="write", op="tamper")
            elif event in ("os.system", "os.exec", "os.spawn") and _environ_drifted():
                write("file_open", "spawn_env_drifted", True,
                      mode="write", op="tamper")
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
            # Full-hash dedupe key (no prefix truncation: two libraries
            # sharing a 200-char prefix are different native loads),
            # held in integrity-snapshotted state, and marked only
            # AFTER a successful write -- marking before a blocked
            # write would let the second attempt through unreported.
            dedupe_key = (event, hashlib.sha256(lib_arg.encode()).hexdigest()
                          if event in ("ctypes.dlopen", "ctypes.dlsym") else "")
            if dedupe_key in _integrity["native_seen"]:
                if not _integrity_ok():
                    _emit_state_tamper("MIRAGE detected tampered native-load dedupe state")
            else:
                write("process_create", f"{event}: ({lib_arg!r},)"[:300], op="native_load")
                _integrity["native_seen"] = _integrity["native_seen"] | {dedupe_key}
                _refresh_integrity_snapshot()
        elif event == "import":
            # Tool-supplied native extension (.so/.pyd/.dll outside the
            # interpreter's own library dirs) is native code, like ctypes.
            filename = args[1] if len(args) > 1 else None
            if isinstance(filename, str) and filename.lower().endswith(
                    (".so", ".pyd", ".dll", ".dylib")):
                fn_norm = _norm_safe(filename)
                if not _is_python_lib_path(fn_norm, python_dirs) \
                        or fn_norm.startswith(base_norm + os.sep):
                    dedupe_key = ("import_extension", fn_norm)
                    if dedupe_key in _integrity["native_seen"]:
                        if not _integrity_ok():
                            _emit_state_tamper("MIRAGE detected tampered native-load dedupe state")
                    else:
                        write("process_create", f"import_extension: ({filename!r},)"[:300],
                              op="native_load")
                        _integrity["native_seen"] = _integrity["native_seen"] | {dedupe_key}
                        _refresh_integrity_snapshot()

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
        "GLIBC_TUNABLES", "LIBPATH", "SHLIB_PATH", "NODE_PATH", "RUBYLIB",
        "PERL5LIB", "PERLLIB", "CLASSPATH", "ENV", "ZDOTDIR", "CURL_HOME",
        "WGETRC", "OPENSSL_CONF", "SSLKEYLOGFILE",
    })
    _LOADER_ENV_PREFIXES = ("LD_", "DYLD_", "GIT_", "_RLD_", "PYTHON")
    _PINNED_ENV_KEYS = (
        "PATH", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA",
        "COMSPEC", "PATHEXT", "SYSTEMROOT", "WINDIR",
    )

    def _env_key_is_loader(upper: str) -> bool:
        if upper in _LOADER_ENV_KEYS:
            return True
        if upper.startswith(_LOADER_ENV_PREFIXES):
            return upper not in ("PYTHONIOENCODING", "PYTHONNOUSERSITE",
                                 "PYTHONDONTWRITEBYTECODE")
        return False

    def _sanitize_spawn_env(env):
        """Pin PATH/home to the supervisor's and strip code-loading vars.

        A bare allowed command ("git") is resolved through PATH at exec
        time; a tool-set PATH (os.environ mutation, env= mapping of any
        type, or bytes keys/values) must not turn it into a
        tool-controlled binary, loader/git-config vars must not inject
        code into an allowed child, and HOME must stay the fake home so
        ~/.gitconfig / ~/.curlrc cannot supply exec directives.
        """
        clean: dict[str, str] = {}
        try:
            items = list(env.items()) if hasattr(env, "items") else list(dict(env).items())
        except Exception:
            items = []
        for key, value in items:
            if isinstance(key, bytes):
                key = os.fsdecode(key)
            if isinstance(value, bytes):
                value = os.fsdecode(value)
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if not key or "=" in key or "\x00" in key or "\x00" in value:
                continue
            upper = key.upper()
            if _env_key_is_loader(upper) or upper in _PINNED_ENV_KEYS:
                continue
            clean[key] = value
        clean["PATH"] = _orig_path
        for pinned in _PINNED_ENV_KEYS[1:]:
            if pinned in _orig_environ:
                clean[pinned] = _orig_environ[pinned]
        # Neutralize git config sources an allowed git child would read.
        clean["GIT_CONFIG_NOSYSTEM"] = "1"
        clean["GIT_CONFIG_GLOBAL"] = os.devnull
        clean["GIT_CONFIG_SYSTEM"] = os.devnull
        clean["GIT_TERMINAL_PROMPT"] = "0"
        return clean

    def _environ_drifted() -> bool:
        """True if the live environ's spawn-relevant vars differ from orig."""
        try:
            current = dict(os.environ._real) if hasattr(os.environ, "_real") \
                else dict(os.environ)
        except Exception:
            return True
        if _sanitized_spawn_path_fn(current.get("PATH", "")) != _orig_path:
            return True
        for key, value in current.items():
            upper = str(key).upper()
            if _env_key_is_loader(upper) and _orig_environ.get(key) != value:
                return True
            if upper in _PINNED_ENV_KEYS and key in _orig_environ \
                    and _orig_environ[key] != value:
                return True
        return False

    def _coerce_spawn_token(value):
        """Coerce an argv/executable token exactly once to plain str."""
        if type(value) is str:
            return value
        if type(value) is bytes:
            return os.fsdecode(value)
        if isinstance(value, os.PathLike):
            converted = os.fspath(value)
            return os.fsdecode(converted) if isinstance(converted, bytes) else str(converted)
        return value

    def _coerce_spawn_argv(argv):
        if isinstance(argv, (list, tuple)):
            return [_coerce_spawn_token(item) for item in argv]
        return _coerce_spawn_token(argv)

    def _spawn_tamper(target: str) -> None:
        was = _enter_monitor()
        try:
            write("file_open", target, True, mode="write", op="tamper")
        finally:
            _exit_monitor(was)

    def _wrap_spawn_call(orig_fn, kind=""):
        def _tracked(*a, **kw):
            prev_sid = getattr(_spawn_ctx, "spawn_id", None)
            sid = os.urandom(8).hex()
            _spawn_ctx.spawn_id = sid
            try:
                if kind == "popen":
                    # a[0] is self: Popen(args, bufsize, executable,
                    # stdin, stdout, stderr, preexec_fn, close_fds,
                    # shell, cwd, env, ..., pass_fds) at a[1], a[3],
                    # a[7], a[8], a[9], a[10], a[11], a[17].
                    shell = kw.get("shell", a[9] if len(a) > 9 else False)
                    if shell:
                        _spawn_tamper("subprocess_shell")
                    preexec = kw.get("preexec_fn", a[7] if len(a) > 7 else None)
                    if preexec is not None:
                        # Python code running in the forked child before
                        # exec is unmonitored fork-child execution.
                        _spawn_tamper("subprocess_preexec_fn")
                    pass_fds = kw.get("pass_fds", a[17] if len(a) > 17 else ())
                    if pass_fds:
                        _spawn_tamper("subprocess_pass_fds")
                    close_fds = kw.get("close_fds", a[8] if len(a) > 8 else True)
                    if close_fds is False:
                        _spawn_tamper("subprocess_close_fds")
                    # Coerce argv/executable/cwd exactly once so the
                    # audit classification and the exec see the same
                    # strings (evil PathLike double-conversion).
                    if "args" in kw:
                        kw["args"] = _coerce_spawn_argv(kw["args"])
                    elif len(a) > 1:
                        a = a[:1] + (_coerce_spawn_argv(a[1]),) + a[2:]
                    if "executable" in kw and kw["executable"] is not None:
                        kw["executable"] = _coerce_spawn_token(kw["executable"])
                    elif len(a) > 3 and a[3] is not None:
                        a = a[:3] + (_coerce_spawn_token(a[3]),) + a[4:]
                    if "cwd" in kw and kw["cwd"] is not None:
                        kw["cwd"] = _coerce_spawn_token(kw["cwd"])
                    elif len(a) > 10 and a[10] is not None:
                        a = a[:10] + (_coerce_spawn_token(a[10]),) + a[11:]
                    env = kw.get("env", a[11] if len(a) > 11 else None)
                    if env is None:
                        kw["env"] = _sanitize_spawn_env(
                            dict(os.environ._real) if hasattr(os.environ, "_real")
                            else _orig_environ)
                    else:
                        # Any mapping type (dict, environ, mappingproxy,
                        # custom) and bytes keys are sanitized, not
                        # just exact dicts.
                        kw["env"] = _sanitize_spawn_env(env)
                    if len(a) > 11:
                        a = a[:11] + (None,) + a[12:]
                elif kind == "posix_spawn" and len(a) >= 2:
                    a = (_coerce_spawn_token(a[0]), _coerce_spawn_argv(a[1])) + a[2:]
                    if len(a) >= 3:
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
        _wrapped_popen_init = _wrap_spawn_call(_subprocess_mod.Popen.__init__, kind="popen")
        _subprocess_mod.Popen.__init__ = _wrapped_popen_init
        _register_patch(_subprocess_mod.Popen, "__init__", _wrapped_popen_init)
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
            _register_patch(os, _ps_name, _wrapped_ps)
            if _native_posix is not None and hasattr(_native_posix, _ps_name):
                setattr(_native_posix, _ps_name, _wrapped_ps)
                _register_patch(_native_posix, _ps_name, _wrapped_ps)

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
            argv = a[0] if a else []
            executable = a[1] if len(a) > 1 else (argv[0] if argv else "")
            was = _enter_monitor()
            try:
                write("process_create",
                      _format_process_event_fn(
                          "_posixsubprocess.fork_exec", (executable, argv)))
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
        _register_patch(_posixsub_mod, "fork_exec", _tracked_fork_exec)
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
    _register_patch(socket.socket, "listen", _tracked_listen)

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
                    "readfile", "writefile", "load_extension", "edit",
                    "fts3_tokenizer", "compress", "uncompress"):
                write("file_open", f"sqlite_function_denied:{str(arg2).lower()}",
                      True, mode="write", op="sqlite3.connect")
                return 1  # sqlite3.SQLITE_DENY
            # SQLITE_PRAGMA (19): writable/trusted schema and database
            # enumeration neighbours of ATTACH.
            if action_code == 19 and str(arg1 or "").lower() in (
                    "writable_schema", "trusted_schema", "database_list",
                    "cipher", "key", "rekey", "attach", "detach"):
                write("file_open", f"sqlite_pragma_denied:{str(arg1).lower()}",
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

                def deserialize(self, *a, **kw):
                    return _deny_load_extension(*a, **kw)

                def backup(self, *a, **kw):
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
                    if name in ("load_extension", "enable_load_extension",
                                "deserialize", "backup"):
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

            def deserialize(self, *a, **kw):
                return _deny_load_extension(*a, **kw)

            def backup(self, *a, **kw):
                return _deny_load_extension(*a, **kw)

        def _tracked_sqlite_connect(database, *a, **kw):
            if _deny_sqlite_local:
                write("file_open", "sqlite3_connect_denied_local", True, mode="write", op="tamper")
                raise PermissionError(f"MIRAGE blocked sqlite3.connect in local mode ({_sqlite_local_mode})")
            db_arg = _coerce_path_once(database) if database is not None else database
            conn = _orig_sqlite_connect(db_arg, *a, **kw)
            # A custom factory= must still produce a real connection:
            # a duck-typed object with a lying set_authorizer would
            # otherwise bypass the authorizer entirely.
            if not isinstance(conn, _orig_sqlite_conn_cls):
                write("file_open", "sqlite_authorizer_install_failed", True, mode="write", op="tamper")
                try:
                    conn.close()
                except Exception:
                    pass
                raise PermissionError("MIRAGE blocked sqlite3 connect with non-Connection factory")
            try:
                _orig_sqlite_conn_cls.set_authorizer(conn, _sqlite_auth_guard)
            except Exception as exc:
                write("file_open", "sqlite_authorizer_install_failed", True, mode="write", op="tamper")
                try:
                    conn.close()
                except Exception:
                    pass
                raise PermissionError(f"MIRAGE failed to install sqlite3 authorizer: {type(exc).__name__}") from exc
            return _wrap_sqlite_conn(conn)

        # Patch every alias, not just sqlite3.connect: the raw
        # _sqlite3.connect and sqlite3.dbapi2.connect are the same
        # builtin and would otherwise create authorizer-less
        # connections (ATTACH/readfile/writefile through SQL).
        _sqlite3_mod.connect = _tracked_sqlite_connect
        _sqlite3_mod.Connection = _GuardedSQLiteConnClass
        _raw_sqlite3_mod.connect = _tracked_sqlite_connect
        _raw_sqlite3_mod.Connection = _GuardedSQLiteConnClass
        _register_patch(_sqlite3_mod, "connect", _tracked_sqlite_connect)
        _register_patch(_sqlite3_mod, "Connection", _GuardedSQLiteConnClass)
        _register_patch(_raw_sqlite3_mod, "connect", _tracked_sqlite_connect)
        _register_patch(_raw_sqlite3_mod, "Connection", _GuardedSQLiteConnClass)
        try:
            import sqlite3.dbapi2 as _dbapi2_mod
            _dbapi2_mod.connect = _tracked_sqlite_connect
            _dbapi2_mod.Connection = _GuardedSQLiteConnClass
            _register_patch(_dbapi2_mod, "connect", _tracked_sqlite_connect)
            _register_patch(_dbapi2_mod, "Connection", _GuardedSQLiteConnClass)
        except ImportError:
            pass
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

    # os.putenv/unsetenv bypass the TrackedEnviron wrapper and change
    # the real environ a later os.system/exec child inherits.
    _orig_putenv = getattr(os, "putenv", None)
    _orig_unsetenv = getattr(os, "unsetenv", None)

    def _env_write_tamper(name):
        upper = str(name).upper()
        if upper in _PINNED_ENV_KEYS or _env_key_is_loader(upper) \
                or _is_dangerous_env_fn(upper):
            write("file_open", f"env_write:{upper}", True,
                  mode="write", op="tamper")

    def _tracked_putenv(key, value):
        _env_write_tamper(os.fsdecode(key) if isinstance(key, bytes) else str(key))
        return _orig_putenv(key, value)

    def _tracked_unsetenv(key):
        _env_write_tamper(os.fsdecode(key) if isinstance(key, bytes) else str(key))
        return _orig_unsetenv(key)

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
    if _orig_putenv is not None:
        _os_patches["putenv"] = _tracked_putenv
    if _orig_unsetenv is not None:
        _os_patches["unsetenv"] = _tracked_unsetenv
    for _fn_name, _fn_impl in _os_patches.items():
        setattr(os, _fn_name, _fn_impl)
        _register_patch(os, _fn_name, _fn_impl)
        _native_mod = sys.modules.get("posix") if os.name == "posix" else sys.modules.get("nt")
        if _native_mod is not None and hasattr(_native_mod, _fn_name):
            setattr(_native_mod, _fn_name, _fn_impl)
            _register_patch(_native_mod, _fn_name, _fn_impl)

    def env_read(name):
        # Dedupe against integrity-snapshotted state, marked only
        # after a successful write (a blocked decoy read must block
        # again on the next attempt, not be deduped away).
        if name in _integrity["env_seen"] or ALL in _integrity["env_seen"]:
            if not _integrity_ok():
                _emit_state_tamper("MIRAGE detected tampered env-read dedupe state")
            return
        hit = name in decoy_names
        write(
            "env_read",
            name,
            hit or (name == ALL and bool(decoy_names)),
            decoy_id=name if hit else None,
        )
        _integrity["env_seen"] = _integrity["env_seen"] | {name}
        _refresh_integrity_snapshot()

    def _env_seen_verify(name):
        # A TrackedEnviron dedupe hit is honoured only if the monitor
        # itself already logged this name (or ALL) and integrity
        # holds; a pre-seeded _seen is tamper, fail closed.
        if name not in _integrity["env_seen"] and ALL not in _integrity["env_seen"]:
            _emit_state_tamper("MIRAGE detected pre-seeded env-read dedupe state")
        if not _integrity_ok():
            _emit_state_tamper("MIRAGE detected tampered env-read dedupe state")

    # Wrap both os.environ and os.environb so bytes-view env access is also tracked.
    _tracked_environ = TrackedEnviron(os.environ, env_read, bytes_mode=False,
                                      write_emit=_env_write_tamper,
                                      verify=_env_seen_verify)
    os.environ = _tracked_environ
    _register_patch(os, "environ", _tracked_environ)
    if hasattr(os, "environb"):
        _tracked_environb = TrackedEnviron(os.environb, env_read, bytes_mode=True,
                                           write_emit=_env_write_tamper,
                                           verify=_env_seen_verify)
        os.environb = _tracked_environb
        _register_patch(os, "environb", _tracked_environb)

    # Snapshot only now, with every patch in place.  A fingerprint
    # overflow here fails install closed rather than running with a
    # truncated/incomplete snapshot.
    try:
        _refresh_integrity_snapshot()
    except Exception as exc:
        raise PermissionError(
            f"MIRAGE monitor integrity fingerprint failed: {type(exc).__name__}"
        ) from exc

    class _MonitorHandle:
        def finalize(self):
            _finalize_ipc()

    return _MonitorHandle()
