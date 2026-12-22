"""Audit hook that writes what a tool does to a JSON-lines file.

ENVIRONMENT READS. Python's audit hook cannot see os.environ, so install() swaps
os.environ for TrackedEnviron, which logs env_read events. It CANNOT catch:
  - os.environb / os.getenvb (a separate bytes view that skips the wrapper)
  - ctypes or C extensions calling libc getenv() or reading the C `environ` array
  - a reference to the real os.environ taken before install() ran
  - a child process inheriting the environment (we log the process start, not what it reads)
  - the tool reading /proc/self/environ (Linux): logged as a normal file_open, not env_read
  - code that unwraps the wrapper on purpose (e.g. gc / frame inspection). This is
    an honest-mistake detector, not a defence against a determined attacker.
Reports are deduplicated: a name is logged once, and after a whole-environment
dump (*ALL*) later single reads are not repeated.
"""
import json
import os
import sys
from collections.abc import MutableMapping
from datetime import datetime

PROCESS_EVENTS = {"subprocess.Popen", "os.system", "os.exec", "os.spawn",
                  "os.posix_spawn", "os.fork", "os.forkpty", "os.startfile",
                  "_winapi.CreateProcess"}


def _norm(path):
    return os.path.normcase(os.path.realpath(path))


ALL = "*ALL*"  # target used when the whole environment is read at once
_key = str.upper if os.name == "nt" else str  # Windows env names are case-insensitive


class TrackedEnviron(MutableMapping):
    """Stands in for os.environ and reports every read through emit(name).

    Each name is reported once. Once the whole environment has been dumped
    (*ALL*), later single reads are not repeated: the dump already covers them.
    Writes pass through unlogged.
    """

    def __init__(self, real, emit):
        self._real, self._emit, self._seen = real, emit, set()

    def _log(self, name):
        name = _key(str(name))
        if name not in self._seen and ALL not in self._seen:
            self._seen.add(name)
            self._emit(name)

    def __getitem__(self, key):
        self._log(key)
        return self._real[key]

    def get(self, key, default=None):  # also what os.getenv() calls
        self._log(key)
        return self._real.get(key, default)

    def __contains__(self, key):  # "X" in os.environ shows the name exists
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

    def __len__(self):  # a count reveals no secret, so it is not logged
        return len(self._real)

    def __setitem__(self, key, value):
        self._real[key] = value

    def __delitem__(self, key):
        del self._real[key]


def install(log_path, decoy_paths, allow=None, decoy_env=()):
    """Start logging. An audit hook cannot be removed once installed.

    If allow(event) is given and returns False, PermissionError is raised.
    decoy_env: names of fake environment variables, flagged as decoys when read.
    """
    decoys = {_norm(p) for p in decoy_paths}
    decoy_names = {_key(n) for n in decoy_env}
    python_dirs = tuple(_norm(p) + os.sep for p in {sys.prefix, sys.base_prefix})
    log = open(log_path, "a", encoding="utf-8")  # opened BEFORE the hook, so not logged

    def write(event, target, decoy=False, **extra):
        entry = {"time": datetime.now().isoformat(), "event": event,
                 "target": target, "decoy": decoy, **extra}
        entry["blocked"] = allow is not None and not allow(entry)
        log.write(json.dumps(entry) + "\n")
        log.flush()
        if entry["blocked"]:
            raise PermissionError(f"MIRAGE blocked {event}: {target}")

    def hook(event, args):
        if event == "open":
            path, mode, flags = args
            if isinstance(path, int):  # already-open file descriptor
                return
            path = _norm(os.fsdecode(path))
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            # skip Python loading its own libraries (noise)
            if not writing and path.startswith(python_dirs) and path.endswith((".py", ".pyc")):
                return
            write("file_open", path, path in decoys, mode="write" if writing else "read")
        elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            if args[1] is not None:
                write("socket_connect", str(args[1]))
        elif event in PROCESS_EVENTS:
            write("process_create", f"{event}: {args!r}"[:300])

    sys.addaudithook(hook)

    def env_read(name):
        hit = name in decoy_names
        write("env_read", name, hit or (name == ALL and bool(decoy_names)),
              decoy_id=name if hit else None)

    # Same process, so tools that call os.environ / os.getenv now go through the wrapper.
    os.environ = TrackedEnviron(os.environ, env_read)
