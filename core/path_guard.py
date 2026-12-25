"""Leaf filesystem-path validation primitives (no dependency on config or secrets_store)."""
from __future__ import annotations

import os
import stat
from pathlib import Path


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


def validate_secret_location(path: Path, *, base_dir: Path, env_var: str = "") -> Path:
    """Reject relative paths, symlinks, and any path inside the application/tool directory."""
    label = env_var or "secret path"
    if not path.is_absolute():
        raise PermissionError(f"{label} must be an absolute path: {path}")
    if path.is_symlink():
        raise PermissionError(f"refusing symlink {label}: {path}")
    base_resolved = base_dir.resolve()
    cand_abs = Path(os.path.abspath(str(path)))
    cand_res = path.resolve(strict=False)
    if cand_abs.is_relative_to(base_resolved) or cand_res.is_relative_to(base_resolved):
        raise PermissionError(f"refusing {label} inside application directory: {path}")
    return cand_abs


def validate_db_path(raw_path: str | Path, *, base_dir: Path) -> Path:
    """Validate MIRAGE_DB_PATH override: absolute, non-symlink (file & parent), outside base_dir."""
    p = Path(raw_path)
    if p.parent.is_symlink():
        raise PermissionError(f"refusing MIRAGE_DB_PATH under symlink parent directory: {p.parent}")
    cand = validate_secret_location(p, base_dir=base_dir, env_var="MIRAGE_DB_PATH")
    validate_secret_file(cand)
    return cand
