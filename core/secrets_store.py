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
from pathlib import Path

from config import BASE_DIR

_log = logging.getLogger("mirage.secrets")
_WRITE_LOCK = threading.Lock()


def secrets_dir() -> Path:
    """Return the application-private directory for credentials and keys."""
    override = os.getenv("MIRAGE_SECRETS_DIR", "").strip()
    if override:
        return Path(override)
    if os.name == "nt":
        root = os.getenv("LOCALAPPDATA", "").strip()
        base = Path(root) if root else (Path.home() / "AppData" / "Local")
    else:
        root = os.getenv("XDG_CONFIG_HOME", "").strip()
        base = Path(root) if root else (Path.home() / ".config")
    return base / "mirage" / "secrets"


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
        target = Path(override)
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
