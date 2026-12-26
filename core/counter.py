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
        deadline = time.monotonic() + max(0.0, timeout)
        delay = 0.005
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out waiting for counter lock")
                time.sleep(min(delay, remaining))
                delay = min(delay * 1.5, 0.02)

    def _unlock_fd(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def _locked_counter(path: Path, timeout: float = 10.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.0, timeout)
    with _THREAD_LOCK:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for counter lock")
            fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                _lock_fd(fd, timeout=remaining)
                if os.name == "posix":
                    try:
                        fst = os.fstat(fd)
                        pst = os.stat(str(path))
                        if fst.st_ino != pst.st_ino or fst.st_dev != pst.st_dev:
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
    data = text.encode("utf-8")
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write to counter file")
        written += n
    os.fsync(fd)


def increment_counter(path: Path, timeout: float = 10.0) -> int:
    """Atomically increment the integer counter at `path` and return the new value."""
    with _locked_counter(path, timeout=timeout) as fd:
        count = _read_fd(fd) + 1
        _write_fd(fd, str(count))
        return count


def read_counter(path: Path, timeout: float = 10.0) -> str | None:
    """Read the current counter text safely, or None if missing/empty."""
    if not path.exists():
        return None
    with _locked_counter(path, timeout=timeout) as fd:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 64).decode("utf-8", errors="replace").strip()
        return raw or None


def set_counter(path: Path, value: str | None, timeout: float = 10.0) -> None:
    """Set or reset the counter safely on the locked inode (no uncoordinated unlink)."""
    if value is None:
        if not path.exists():
            return
        with _locked_counter(path, timeout=timeout) as fd:
            _write_fd(fd, "")
        return
    with _locked_counter(path, timeout=timeout) as fd:
        _write_fd(fd, str(value))
