"""Leaf filesystem-path validation primitives (no dependency on config or secrets_store)."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if is_junc is not None:
        try:
            if is_junc(path):
                return True
        except OSError:
            return True
    if os.name == "nt" and path.exists():
        try:
            st = os.lstat(path)
            if getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
                return True
        except OSError:
            return True
    return False


def validate_secret_file(path: Path) -> None:
    """Reject symlinks, non-regular files, and insecure POSIX permissions/ownership."""
    if _is_symlink_or_junction(path):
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
    """Validate MIRAGE_DB_PATH override: absolute, non-symlink/junction (file & all ancestors), outside base_dir."""
    p = Path(raw_path)
    cand = validate_secret_location(p, base_dir=base_dir, env_var="MIRAGE_DB_PATH")
    for anc in (p, *p.parents):
        if anc == anc.parent:
            break
        if sys.platform == "darwin" and str(anc) in ("/tmp", "/var"):
            continue
        if _is_symlink_or_junction(anc):
            raise PermissionError(f"refusing MIRAGE_DB_PATH with symlink/junction ancestor: {anc}")
    validate_secret_file(cand)
    return cand
