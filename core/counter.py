"""Concurrency-safe file counter using in-process threading locks and OS file locks."""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

_THREAD_LOCK = threading.Lock()

if os.name == "nt":
    import msvcrt

    def _lock_fd(fd: int, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for counter lock")
                time.sleep(0.005)

    def _unlock_fd(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _lock_fd(fd: int, timeout: float = 10.0) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX)

    def _unlock_fd(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def _locked_counter(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with _THREAD_LOCK:
        while True:
            fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                _lock_fd(fd)
                if os.name == "posix":
                    try:
                        if os.fstat(fd).st_ino != os.stat(str(path)).st_ino:
                            _unlock_fd(fd)
                            continue
                    except FileNotFoundError:
                        _unlock_fd(fd)
                        continue
                try:
                    yield fd
                finally:
                    _unlock_fd(fd)
                return
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _read_fd(fd: int) -> int:
    os.lseek(fd, 0, os.SEEK_SET)
    raw = os.read(fd, 64).decode("utf-8", errors="replace").strip()
    if not raw:
        return 0
    return int(raw)


def _write_fd(fd: int, text: str) -> None:
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, text.encode("utf-8"))
    os.fsync(fd)


def increment_counter(path: Path) -> int:
    """Atomically increment the integer counter at `path` and return the new value."""
    with _locked_counter(path) as fd:
        count = _read_fd(fd) + 1
        _write_fd(fd, str(count))
        return count


def read_counter(path: Path) -> str | None:
    """Read the current counter text safely, or None if missing/empty."""
    if not path.exists():
        return None
    with _locked_counter(path) as fd:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 64).decode("utf-8", errors="replace").strip()
        return raw or None


def set_counter(path: Path, value: str | None) -> None:
    """Set or reset the counter safely."""
    if value is None:
        with _THREAD_LOCK:
            path.unlink(missing_ok=True)
        return
    with _locked_counter(path) as fd:
        _write_fd(fd, str(value))
