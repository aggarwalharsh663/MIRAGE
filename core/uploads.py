"""Save an uploaded test tool into uploads/<name>/."""
import json

from config import BASE_DIR

MAX_TOOL_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 64 * 1024


def save_upload(tool_bytes, manifest_bytes):
    """Check the manifest, save both files, return the folder relative to the project."""
    if len(tool_bytes) > MAX_TOOL_BYTES:
        raise ValueError(f"tool.py exceeds maximum size ({MAX_TOOL_BYTES} bytes)")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest.json exceeds maximum size ({MAX_MANIFEST_BYTES} bytes)")
    try:
        tool_bytes.decode("utf-8")
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError("uploaded files must be valid UTF-8") from exc
    perms = manifest.get("claimed_permissions", []) if isinstance(manifest, dict) else None
    if not isinstance(perms, list) or not all(isinstance(p, str) for p in perms):
        raise ValueError("manifest needs a claimed_permissions list of strings")
    name = "".join(c for c in str(manifest.get("name", "")) if c.isalnum() or c in "-_")[:50]
    if not name:
        raise ValueError("manifest needs a name")
    uploads_root = (BASE_DIR / "uploads").resolve()
    uploads_root.mkdir(parents=True, exist_ok=True)
    folder = (uploads_root / name).resolve()
    if not folder.is_relative_to(uploads_root) or folder == uploads_root or folder.is_symlink():
        raise ValueError("invalid upload destination")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tool.py").write_bytes(tool_bytes)
    (folder / "manifest.json").write_bytes(manifest_bytes)
    return f"uploads/{name}"
