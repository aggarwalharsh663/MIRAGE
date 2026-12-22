"""Save an uploaded test tool into uploads/<name>/."""
import json
import os
import shutil
import tempfile
from pathlib import Path

from config import BASE_DIR

MAX_TOOL_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 64 * 1024


def save_upload(tool_bytes, manifest_bytes, *, allow_overwrite: bool = False):
    """Check the manifest, stage atomically, and save both files without silent overwrite."""
    if len(tool_bytes) > MAX_TOOL_BYTES:
        raise ValueError(f"tool.py exceeds maximum size ({MAX_TOOL_BYTES} bytes)")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest.json exceeds maximum size ({MAX_MANIFEST_BYTES} bytes)")
    try:
        tool_bytes.decode("utf-8")
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("uploaded files must be valid UTF-8 and JSON") from exc
    perms = manifest.get("claimed_permissions", []) if isinstance(manifest, dict) else None
    if not isinstance(perms, list) or not all(isinstance(p, str) for p in perms):
        raise ValueError("manifest needs a claimed_permissions list of strings")

    raw_name = str(manifest.get("name", ""))
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name or "\x00" in raw_name:
        raise ValueError("invalid upload name")
    name = "".join(c for c in raw_name if c.isalnum() or c in "-_")[:50]
    if not name:
        raise ValueError("manifest needs a name")

    uploads_root = (BASE_DIR / "uploads").resolve()
    uploads_root.mkdir(parents=True, exist_ok=True)
    raw_folder = uploads_root / name
    if raw_folder.is_symlink():
        raise ValueError("invalid upload destination: symlink")
    folder = raw_folder.resolve()
    if not folder.is_relative_to(uploads_root) or folder == uploads_root:
        raise ValueError("invalid upload destination")

    staging = Path(tempfile.mkdtemp(prefix=f".tmp_{name}_", dir=uploads_root))
    try:
        (staging / "tool.py").write_bytes(tool_bytes)
        (staging / "manifest.json").write_bytes(manifest_bytes)
        if not allow_overwrite:
            try:
                os.rename(staging, folder)
            except FileExistsError as exc:
                raise FileExistsError(f"upload target {name!r} already exists; overwrite is not permitted") from exc
            except OSError as exc:
                if folder.exists():
                    raise FileExistsError(f"upload target {name!r} already exists; overwrite is not permitted") from exc
                raise ValueError(f"failed to finalize upload: {exc}") from exc
        else:
            folder.mkdir(parents=False, exist_ok=True)
            for fname in ("tool.py", "manifest.json"):
                dst = folder / fname
                if dst.is_symlink():
                    raise ValueError("invalid upload destination: symlink")
                os.replace(staging / fname, dst)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return f"uploads/{name}"
