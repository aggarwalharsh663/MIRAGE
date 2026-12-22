# MIRAGE Security & Threat Model

## Threat Model

- **Untrusted inputs**:
  - **Tool code** (`tool.py`, `manifest.json`, uploaded tools): treated as potentially hostile and adversarial.
  - **The `grants` dictionary**: treated as untrusted input because it may originate from AI-generated launch code or untrusted callers.
  - **HTTP API / Dashboard inputs**: treated as untrusted user input (`tool_id`, `path`, `args`, `grants_text`, `Authorization` headers).
- **Not defended (known boundaries)**:
  - **In-process audit hook tampering (`mode="local"`)**: In local mode, `sys.addaudithook` and `TrackedEnviron` run in the **same Python process** as the tool. A hostile tool can bypass them via `os.environb`, `ctypes`/C `getenv`, child processes, `/proc/self/environ`, or tamper with its own event log. **Local mode is behaviour monitoring, not a hardened sandbox.**
  - **Containerized execution (`mode="docker"`)** provides OS/network/filesystem isolation (`--read-only`, `--cap-drop ALL`, `--internal` network, non-root user, resource limits), though `container_runner.py` still runs Python audit hooks inside the container and defends against `/out/events.jsonl` tampering via permission checks + host-side append/format verification.
