# MIRAGE Security & Threat Model

## Threat Model

- **Untrusted inputs**:
  - **Tool code** (`tool.py`, `manifest.json`, uploaded tools): treated as potentially hostile and adversarial.
  - **The `grants` dictionary**: treated as untrusted input because it may originate from AI-generated launch code or untrusted callers.
  - **HTTP API / Dashboard inputs**: treated as untrusted user input (`tool_id`, `path`, `args`, `grants_text`, `Authorization` headers).
- **Not defended (known boundaries)**:
  - **In-process audit hook boundaries (`mode="local"`)**: In local mode, `sys.addaudithook`, `TrackedEnviron`, and `os`/`posix`/`nt` wrappers run in the **same Python process** as the tool. Monitor mode detects and scores behaviour (without blocking); block mode raises `PermissionError` before Python-level calls (`open`, `dir_fd`, `ctypes.dlopen`, `socket.bind`), but in-process hooks are **not** a hardened OS/memory isolation boundary against pre-loaded C extensions or CPython memory introspection.
  - **Process-tree containment**: Windows uses Win32 Job Objects (`kernel_job_object`); Linux uses cgroup v2 when available (`kernel_cgroup_v2`) and otherwise falls back to best-effort `pgid`/`/proc` scanning (`best_effort_posix_scan`), where detached `setsid` descendants may survive and `tree_terminated` is truthfully reported as `False` (`termination_incomplete`).
  - **Containerized execution (`mode="docker"`)**: Intended to provide OS/network/filesystem isolation (`--read-only`, `--cap-drop ALL`, `--internal` network, non-root user, resource limits, `require_complete=True` on `/out/events.jsonl`), and requires a running Docker daemon to verify dynamically.

## Hardening Controls & Dependency Status
- **API & UI State Machine**: Endpoints require session+CSRF or Bearer token auth with least-privilege RBAC (`api/security.py`). `POST /api/monitor` enforces server-side execution records (`run_id`) so `block=true` cannot fabricate a run chain before execution.
- **Process Tree & Evidence Integrity**: `core/runner.py` uses `core/proctree.py` (Win32 Job Objects / POSIX `pgid`) to terminate child and grandchild processes on timeout, and signs events into an HMAC-SHA256 chain (`core/evidence.py`) over a supervisor-owned loopback pipe.
- **Secret Redaction & Env Isolation**: `core/runner.py` defaults to `clean_env=True` (explicit allowlist), `core/monitor.py` / `container_runner.py` redact process arguments, and `core/redact.py` scrubs grant values and secret patterns from audit outputs and errors.
- **Dependency Advisory (`pillow==13.0.0`)**: `pip-audit` reports `GHSA-rr9w-vmjp-9cg9` (`CVE-2026-137940`, Medium, `ImageMath` integer overflow on crafted mode `I` TIFFs) in `pillow 13.0.0`, introduced transitively by `streamlit==1.68.0`. `13.0.0` is currently the latest release on PyPI with no upstream fix version available. MIRAGE does not import `PIL`/`Pillow` or use `ImageMath` at runtime.
- **Credential, Key & Override Isolation**: Persistent operator tokens, `session_secret`, `revocations.json` (HMAC-protected with monotonic `seq` and `min_iat` recovery via `python -m api.security recover-revocations`), `db_key`, `evidence_key`, and `evidence_keyring.json` are stored in the OS user-private config directory (`%LOCALAPPDATA%\mirage\secrets` on Windows, `$XDG_CONFIG_HOME/mirage/secrets` on POSIX) outside `data/`. `MIRAGE_SECRETS_DIR` and `MIRAGE_*_FILE` overrides must be absolute paths outside application directories and must not be symlinks. `MIRAGE_API_TOKEN` defaults to `read`-only scope unless `MIRAGE_API_SCOPES` explicitly grants additional scopes. `/docs` and `/openapi.json` are intentionally unmapped by the fail-closed route allowlist (returning HTTP 403).
- **Runtime Dependencies (`requirements.txt`)**: Pinned runtime dependencies include `fastapi==0.168.1`, `uvicorn==0.58.0`, `streamlit==1.68.0`, `httpx==0.29.0`, `pydantic==2.14.4`, and `cryptography==51.0.1` (AES-256-GCM DB encryption in `core/db.py`).
