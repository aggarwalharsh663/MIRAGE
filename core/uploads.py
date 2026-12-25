"""Save an uploaded test tool into uploads/<name>/."""
import ast
import json
import os
import shutil
import tempfile
import threading
from pathlib import Path

from config import BASE_DIR
from core import policy

MAX_TOOL_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
_UPLOAD_LOCK = threading.Lock()


def save_upload(tool_bytes, manifest_bytes, *, allow_overwrite: bool = False):
    """Check the manifest, stage atomically, and save both files without silent overwrite."""
    if not isinstance(tool_bytes, (bytes, bytearray)) or not isinstance(manifest_bytes, (bytes, bytearray)):
        raise ValueError("uploaded payloads must be bytes")
    if len(tool_bytes) > MAX_TOOL_BYTES:
        raise ValueError(f"tool.py exceeds maximum size ({MAX_TOOL_BYTES} bytes)")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest.json exceeds maximum size ({MAX_MANIFEST_BYTES} bytes)")
    try:
        tool_src = bytes(tool_bytes).decode("utf-8")
        manifest = json.loads(bytes(manifest_bytes).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("uploaded files must be valid UTF-8 and JSON") from exc
    try:
        ast.parse(tool_src)
    except SyntaxError as exc:
        raise ValueError(f"tool.py must be valid Python syntax: {exc.msg}") from exc
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    unknown_keys = set(manifest.keys()) - policy.ALLOWED_MANIFEST_KEYS
    if unknown_keys:
        raise ValueError(f"unknown manifest fields: {sorted(unknown_keys)}")
    perms = manifest.get("claimed_permissions", [])
    if not isinstance(perms, list) or not all(isinstance(p, str) for p in perms):
        raise ValueError("manifest needs a claimed_permissions list of strings")

    raw_name = str(manifest.get("name", ""))
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name or "\x00" in raw_name:
        raise ValueError("invalid upload name")
    name = "".join(c for c in raw_name if c.isalnum() or c in "-_")[:50]
    if not name:
        raise ValueError("manifest needs a name")

    uploads_base = BASE_DIR / "uploads"
    if uploads_base.is_symlink():
        raise ValueError("invalid uploads root: symlink")
    uploads_root = uploads_base.resolve()
    uploads_root.mkdir(parents=True, exist_ok=True)

    with _UPLOAD_LOCK:
        raw_folder = uploads_root / name
        if raw_folder.is_symlink():
            raise ValueError("invalid upload destination: symlink")
        folder = raw_folder.resolve()
        if not folder.is_relative_to(uploads_root) or folder == uploads_root:
            raise ValueError("invalid upload destination")

        staging = Path(tempfile.mkdtemp(prefix=f".tmp_{name}_", dir=uploads_root))
        try:
            for fname, data in (("tool.py", bytes(tool_bytes)), ("manifest.json", bytes(manifest_bytes))):
                fpath = staging / fname
                fpath.write_bytes(data)
                try:
                    os.chmod(fpath, 0o600)
                except OSError:
                    pass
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
                if raw_folder.is_symlink():
                    raise ValueError("invalid upload destination: symlink")
                folder.mkdir(parents=False, exist_ok=True)
                if raw_folder.is_symlink() or not raw_folder.resolve().is_relative_to(uploads_root):
                    raise ValueError("invalid upload destination: symlink race detected")
                for fname in ("tool.py", "manifest.json"):
                    dst = folder / fname
                    if dst.is_symlink():
                        raise ValueError("invalid upload destination: symlink")
                    os.replace(staging / fname, dst)
        finally:
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
    return f"uploads/{name}"
