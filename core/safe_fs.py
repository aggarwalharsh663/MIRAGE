"""TOCTOU-resistant path traversal helpers using step-by-step dir_fd + O_NOFOLLOW."""
from __future__ import annotations

import os
import stat
from pathlib import Path


def open_beneath_nofollow(
    root: str | Path,
    rel_path: str | Path,
    flags: int = os.O_RDONLY,
    mode: int = 0o600,
) -> int:
    """Open ``rel_path`` strictly beneath ``root`` without following symlinks.

    On POSIX systems supporting ``dir_fd`` and ``O_NOFOLLOW``, walks each path
    component with ``O_DIRECTORY | O_NOFOLLOW`` relative to the previous open
    directory descriptor so the kernel rejects symlink swaps atomically at
    every step (eliminating check-then-use string races).
    """
    root_path = Path(root)
    rel = Path(rel_path)
    if rel.is_absolute() or not rel.parts:
        raise ValueError(f"rel_path must be a non-empty relative path: {rel_path!r}")
    for part in rel.parts:
        if part in ("", ".", "..") or "\x00" in part or "\\" in part or "/" in part:
            raise ValueError(f"unsafe path component in {rel_path!r}: {part!r}")

    if os.name == "posix" and os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        dir_fd = os.open(str(root_path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in rel.parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            final_flags = flags | os.O_NOFOLLOW
            if hasattr(os, "O_CLOEXEC"):
                final_flags |= os.O_CLOEXEC
            return os.open(rel.parts[-1], final_flags, mode, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)

    # Windows fallback: validate every existing component is not a symlink or reparse point,
    # then verify containment before opening.
    resolved_root = root_path.resolve()
    cur = resolved_root
    for part in rel.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x400):
            raise PermissionError(f"symlink or reparse point rejected: {cur}")
    if resolved_root not in cur.parents:
        raise PermissionError(f"path escapes root: {cur}")
    return os.open(str(cur), flags, mode)
