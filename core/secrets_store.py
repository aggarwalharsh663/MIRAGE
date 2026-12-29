"""Application-private secret storage outside tool-accessible directories.

Stores operator credentials and cryptographic keys in an OS user-private
configuration directory (outside `BASE_DIR` / `data/`), with atomic writes,
0o600 permissions, symlink rejection, and one-time migration from legacy
`data/` paths.
"""
from __future__ import annotations

import logging
import os
import secrets
import stat
import threading
import time
from pathlib import Path

from config import BASE_DIR
from core import path_guard

_log = logging.getLogger("mirage.secrets")
_WRITE_LOCK = threading.Lock()


def validate_secret_location(path: Path, *, env_var: str = "") -> Path:
    """Reject relative paths, symlinks, and any path inside the application/tool directory."""
    return path_guard.validate_secret_location(path, base_dir=BASE_DIR, env_var=env_var)


def validate_db_path(raw_path: str | Path) -> Path:
    """Validate MIRAGE_DB_PATH override: absolute, non-symlink (file & parent), outside BASE_DIR."""
    return path_guard.validate_db_path(raw_path, base_dir=BASE_DIR)


def db_protected_paths(db_path: Path | None = None) -> tuple[str, ...]:
    """Return the active database file and its SQLite sidecar/backup paths for monitor protection."""
    import config as _cfg
    paths: list[Path] = []
    if db_path is not None:
        paths.append(Path(db_path))
    else:
        env_db = os.getenv("MIRAGE_DB_PATH", "").strip()
        if env_db:
            paths.append(validate_db_path(env_db))
        try:
            from core import db as _db
            paths.append(Path(_db._active_db_path()))
        except Exception:
            pass
        paths.append(Path(_cfg.DB_PATH))
    out: list[str] = []
    for p in paths:
        s = str(p)
        for cand in (s, f"{s}-wal", f"{s}-shm", f"{s}-journal", f"{s}.bak", f"{s}.tmp"):
            norm_c = os.path.normcase(os.path.realpath(cand))
            if norm_c not in out:
                out.append(norm_c)
    return tuple(out)


def secrets_dir() -> Path:
    """Return the CWD-independent, application-private directory for credentials and keys.

    The default location is validated exactly like an operator override:
    a relative ``XDG_CONFIG_HOME``/``LOCALAPPDATA`` (which would resolve
    against the process CWD, possibly a tool directory) is refused, and the
    resulting directory must lie outside the application/tool directory.
    By default this is ``~/.config/mirage/secrets`` (POSIX) or
    ``%LOCALAPPDATA%\\mirage\\secrets`` (Windows) -- which is why the Docker
    mount guard in mirage.sandbox refuses ``~/.config``/AppData trees.
    """
    override = os.getenv("MIRAGE_SECRETS_DIR", "").strip()
    if override:
        return validate_secret_location(Path(override), env_var="MIRAGE_SECRETS_DIR")
    if os.name == "nt":
        root = os.getenv("LOCALAPPDATA", "").strip()
        env_var = "LOCALAPPDATA"
        base = Path(root) if root else (Path.home() / "AppData" / "Local")
    else:
        root = os.getenv("XDG_CONFIG_HOME", "").strip()
        env_var = "XDG_CONFIG_HOME"
        base = Path(root) if root else (Path.home() / ".config")
    if root and not Path(root).is_absolute():
        raise PermissionError(f"{env_var} must be an absolute path: {root!r}")
    if not base.is_absolute():
        raise PermissionError(f"cannot determine absolute secrets base directory: {base!r}")
    candidate = base / "mirage" / "secrets"
    # Same outside-BASE_DIR / non-symlink-final-component validation as an
    # explicit override; resolve only after validation so a symlinked
    # ~/.config (common with dotfiles) keeps working at its real location.
    validate_secret_location(candidate, env_var=env_var)
    return candidate.resolve()


def ensure_private_dir(path: Path) -> Path:
    """Create a private directory, rejecting symlinks/junctions, applying 0o700.

    Missing ancestors are created one at a time with 0o700 (instead of
    ``mkdir(parents=True)`` under the ambient umask) and checked for
    symlink/junction substitution; pre-existing ancestors are left alone
    (chmodding a user's existing ~/.config would be a side effect), the
    final directory is always tightened to 0o700 via an O_NOFOLLOW fd
    where available so a swapped symlink is never chmodded through.
    """
    def _is_link(p: Path) -> bool:
        checker = getattr(path_guard, "_is_symlink_or_junction", None)
        return checker(p) if checker is not None else p.is_symlink()

    if _is_link(path):
        raise PermissionError(f"refusing symlink secrets directory: {path}")
    missing: list[Path] = []
    cursor = path
    while not cursor.exists():
        missing.append(cursor)
        if cursor.parent == cursor:
            break
        cursor = cursor.parent
    for directory in reversed(missing):
        if _is_link(directory):
            raise PermissionError(f"refusing symlink secrets directory: {directory}")
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        if _is_link(directory) or not directory.is_dir():
            raise PermissionError(f"refusing symlink secrets directory: {directory}")
    if _is_link(path) or not path.is_dir():
        raise PermissionError(f"refusing symlink secrets directory: {path}")
    if os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
    else:
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def validate_secret_file(path: Path) -> None:
    """Reject symlinks, non-regular files, and insecure POSIX permissions/ownership."""
    path_guard.validate_secret_file(path)


def atomic_write_secret(path: Path, data: bytes) -> None:
    """Atomically write a secret file with 0o600 permissions, rejecting symlinks."""
    with _WRITE_LOCK:
        ensure_private_dir(path.parent)
        if path.is_symlink():
            raise PermissionError(f"refusing to overwrite symlink secret file: {path}")
        tmp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        if path.is_symlink():
            tmp_path.unlink(missing_ok=True)
            raise PermissionError(f"refusing to overwrite symlink secret file: {path}")
        # Permissions were set on the tmp fd before publication; never chmod
        # the destination path afterwards (a swapped symlink would be
        # followed). os.replace itself replaces a symlink, not its target.
        os.replace(tmp_path, path)


def resolve_secret_path(
    new_filename: str,
    *,
    env_var: str,
    legacy_filename: str | None = None,
) -> Path:
    """Resolve a secret file path outside `data/`, migrating any legacy file safely."""
    override = os.getenv(env_var, "").strip()
    if override:
        target = validate_secret_location(Path(override), env_var=env_var)
        validate_secret_file(target)
        return target

    target = secrets_dir() / new_filename
    validate_secret_file(target)

    if legacy_filename:
        legacy = BASE_DIR / "data" / legacy_filename
        if legacy.exists() and not legacy.is_symlink():
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(legacy), flags)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        return target
                    raw = os.read(fd, 1024 * 1024 + 1)
                finally:
                    os.close(fd)
                if len(raw) > 1024 * 1024:
                    _log.warning("security_event=secret_migration_failed detail=file=%s err=too_large", new_filename)
                    return target
                if raw:
                    if not target.exists():
                        atomic_write_secret(target, raw)
                        _log.info("security_event=secret_migrated detail=file=%s", new_filename)
                    if target.exists():
                        legacy.unlink(missing_ok=True)
            except OSError as exc:
                _log.warning("security_event=secret_migration_failed detail=file=%s err=%s", new_filename, type(exc).__name__)
    return target


def acquire_file_lock(lock_path: Path, timeout: float = 5.0) -> int:
    """Acquire an inter-process exclusive advisory lock on lock_path."""
    ensure_private_dir(lock_path.parent)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            if time.monotonic() >= deadline:
                os.close(fd)
                raise TimeoutError(f"timed out locking secret file: {lock_path}")
            time.sleep(0.01)


def release_file_lock(fd: int) -> None:
    """Release an inter-process advisory lock acquired with acquire_file_lock."""
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(fd)


def validate_hex_key(raw: str, *, min_bytes: int = 32, path: Path | str = "") -> bytes:
    """Strictly validate hex-encoded cryptographic key material; never hash weak/short keys."""
    text = raw.strip()
    if len(text) < min_bytes * 2:
        raise RuntimeError(f"Invalid or short key material ({len(text)} hex chars) at {path}")
    try:
        key_bytes = bytes.fromhex(text)
    except ValueError as exc:
        raise RuntimeError(f"Corrupted non-hex key material at {path}") from exc
    if len(key_bytes) < min_bytes:
        raise RuntimeError(f"Key shorter than {min_bytes} bytes at {path}")
    return key_bytes


def load_or_create_hex_key(key_path: Path, *, min_bytes: int = 32) -> bytes:
    """Atomically load or create a hex-encoded key file under an inter-process lock.

    Uses temp-file write + fsync + validation + atomic publication so concurrent
    startups can never observe or cache a partially written or empty key.
    """
    lock_path = key_path.parent / f".{key_path.name}.lock"
    with _WRITE_LOCK:
        lfd = acquire_file_lock(lock_path)
        try:
            ensure_private_dir(key_path.parent)
            validate_secret_file(key_path)
            if key_path.exists():
                return validate_hex_key(key_path.read_text(encoding="utf-8"), min_bytes=min_bytes, path=key_path)

            new_key = secrets.token_bytes(min_bytes)
            payload = (new_key.hex() + "\n").encode("ascii")
            tmp_path = key_path.parent / f".{key_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
            tfd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(tfd, payload)
                os.fsync(tfd)
            finally:
                os.close(tfd)
            try:
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                validate_hex_key(tmp_path.read_text(encoding="utf-8"), min_bytes=min_bytes, path=tmp_path)
                if key_path.exists():
                    validate_secret_file(key_path)
                    return validate_hex_key(key_path.read_text(encoding="utf-8"), min_bytes=min_bytes, path=key_path)
                os.replace(tmp_path, key_path)
                try:
                    os.chmod(key_path, 0o600)
                except OSError:
                    pass
                if os.name != "nt":
                    try:
                        dfd = os.open(str(key_path.parent), os.O_RDONLY)
                        try:
                            os.fsync(dfd)
                        finally:
                            os.close(dfd)
                    except OSError:
                        pass
                return validate_hex_key(key_path.read_text(encoding="utf-8"), min_bytes=min_bytes, path=key_path)
            finally:
                tmp_path.unlink(missing_ok=True)
        finally:
            release_file_lock(lfd)
