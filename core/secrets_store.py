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

_log = logging.getLogger("mirage.secrets")
_WRITE_LOCK = threading.Lock()


def validate_secret_location(path: Path, *, env_var: str = "") -> Path:
    """Reject relative paths, symlinks, and any path inside the application/tool directory."""
    label = env_var or "secret path"
    if not path.is_absolute():
        raise PermissionError(f"{label} must be an absolute path: {path}")
    if path.is_symlink():
        raise PermissionError(f"refusing symlink {label}: {path}")
    base_resolved = BASE_DIR.resolve()
    cand_abs = Path(os.path.abspath(str(path)))
    cand_res = path.resolve(strict=False)
    if cand_abs.is_relative_to(base_resolved) or cand_res.is_relative_to(base_resolved):
        raise PermissionError(f"refusing {label} inside application directory: {path}")
    return cand_abs


def validate_db_path(raw_path: str | Path) -> Path:
    """Validate MIRAGE_DB_PATH override: absolute, non-symlink (file & parent), outside BASE_DIR."""
    p = Path(raw_path)
    if p.parent.is_symlink():
        raise PermissionError(f"refusing MIRAGE_DB_PATH under symlink parent directory: {p.parent}")
    cand = validate_secret_location(p, env_var="MIRAGE_DB_PATH")
    validate_secret_file(cand)
    return cand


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
    """Return the CWD-independent, application-private directory for credentials and keys."""
    override = os.getenv("MIRAGE_SECRETS_DIR", "").strip()
    if override:
        return validate_secret_location(Path(override), env_var="MIRAGE_SECRETS_DIR")
    if os.name == "nt":
        root = os.getenv("LOCALAPPDATA", "").strip()
        base = Path(root) if root else (Path.home() / "AppData" / "Local")
    else:
        root = os.getenv("XDG_CONFIG_HOME", "").strip()
        base = Path(root) if root else (Path.home() / ".config")
    return (base.resolve() / "mirage" / "secrets")


def ensure_private_dir(path: Path) -> Path:
    """Create a private directory, rejecting symlinks and applying 0o700."""
    if path.is_symlink():
        raise PermissionError(f"refusing symlink secrets directory: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PermissionError(f"refusing symlink secrets directory: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def validate_secret_file(path: Path) -> None:
    """Reject symlinks, non-regular files, and insecure POSIX permissions/ownership."""
    if path.is_symlink():
        raise PermissionError(f"refusing symlink secret file: {path}")
    if not path.exists():
        return
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"secret path is not a regular file: {path}")
    if os.name != "nt":
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"secret file owner mismatch: {path}")
        if st.st_mode & 0o077:
            try:
                os.chmod(path, 0o600)
            except OSError as exc:
                raise PermissionError(f"insecure permissions on secret file: {path}") from exc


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
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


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
                st = os.lstat(legacy)
                if stat.S_ISREG(st.st_mode):
                    if not target.exists():
                        raw = legacy.read_bytes()
                        if raw:
                            atomic_write_secret(target, raw)
                            _log.info("security_event=secret_migrated detail=file=%s", new_filename)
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
