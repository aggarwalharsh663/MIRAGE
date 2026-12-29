# MIRAGE Security Audit (`docs/AUDIT.md`)

> Historical audit snapshot: line numbers below refer to the code at audit time and have since drifted. Statuses were re-checked against the current tree for the e1875fd fix pass (mock cap and dependency locking below reflect current code, not audit-time code).

Audited files: `api/main.py`, `mock_server.py`, `dashboard/app.py` (no `dashboard/access_tab.py` exists; Access Audit UI is in `dashboard/app.py`), `core/db.py`, `core/report.py`, `core/uploads.py`, `start.bat`, `requirements.txt`.

## Findings

| ID | Severity | Location | Trigger / Exploit | Planned Fix | Status |
|---|---|---|---|---|---|
| **A-01** | **Medium** | `api/main.py:89-132` (`submit_tool`, `create_run`, `list_runs`) | Unbounded request body before JSON parsing; `manifest.json` size unchecked in `submit_tool`; `list_runs` / `get_events` lack rate limiting & row limits. | Reject `Content-Length > 64 KB` in middleware (`413`), cap `manifest.json` read size, rate-limit read endpoints, and cap `list_runs(limit=200)`. | **Fixed** (`test_api_content_length_middleware_and_read_limit`) |
| **M-01** | **Medium** | `mock_server.py:55-57` (`Handler.handle_any`) | Repeated POST requests append to `data/mock_server.log` without bound, exhausting disk space. | Enforce a log cap; stop appending once exceeded. | **Fixed** (current caps in `mock_server.py`: `MAX_LOG_BYTES` 2 MiB total, `MAX_LOG_ENTRY_BYTES` 64 KiB per entry, `MAX_BODY_BYTES` 1 MiB, `MAX_REQUESTS` 256, header caps; `test_mock_server_log_size_capped`) |
| **R-01** | **Medium** | `core/report.py:14-25` (`build`) | Tool-controlled strings (`tool_dir`, `error`, `manifest`, `args`, `events`) containing ```` ``` ```` or newlines break out of Markdown code blocks / inject headings or links. | Sanitize inline strings (strip newlines/backticks) and escape triple backticks inside fenced JSON blocks. | **Fixed** (`test_report_escapes_backticks_and_inline_newlines`) |
| **S-01** | **Medium** | `requirements.txt:1-4` | All dependencies (`fastapi`, `uvicorn`, `streamlit`, `httpx`) are completely unpinned, allowing unverified/breaking or compromised minor/major upgrades. | Pin exact tested versions in `requirements.txt` and add `requirements-dev.txt` (including `pip-audit`). | **Fixed for the locked set**: `requirements.txt` is a full hash-locked set (47 exact-pinned distributions, direct and transitive, each with `--hash` entries, including `redis==5.2.1` and `pillow==13.0.0`) and GitHub Actions are SHA-pinned. Residual limit: the lock is only as fresh as its last regeneration, and `pip-audit` (in `requirements-dev.txt`) still reports the open `pillow` advisory noted in `docs/SECURITY.md`. |
| **D-01** | **Low** | `dashboard/app.py:82-120` (Access Audit tab) | `st.write` / `st.error` render tool-controlled strings with Markdown formatting; uploaded tools can run in local mode without explicit opt-in. | Use `st.code` for untrusted tool sets, show `scope`, and require explicit opt-in (`MIRAGE_ALLOW_LOCAL_UNTRUSTED=1`, legacy `MIRAGE_ALLOW_LOCAL=1`, / `allow_local=True`) for local mode on uploaded tools. | **Fixed** (`test_uploaded_tool_blocked_in_local_mode_without_opt_in`) |
| **DB-01** | **Low** | `core/db.py:67-70` (`list_runs`) | `SELECT * FROM runs ORDER BY id DESC` returns all rows with no `LIMIT`. | Add `limit=200` default parameter. | **Fixed** (`tests/test_api.py`) |
| **SB-01** | **Low** | `start.bat:26,34-39` | Installs unpinned `requirements.txt` on missing imports; kills any PID on ports 9999/8000/8501. | Resolved by pinning `requirements.txt` (`S-01`); port cleanup is intentional for local dev launcher. | **Fixed**: `start.bat` installs pinned requirements into the project `.venv` only and stops only processes whose command line is recognisably a MIRAGE server; it no longer kills arbitrary PIDs on ports 9999/8000/8501. |

## Verified Secure Controls (No Finding)
- `api/main.py`: Bearer token comparison uses `hmac.compare_digest`; rate limiter keys on the direct peer; `X-Forwarded-For` is honoured only from explicitly configured `MIRAGE_TRUSTED_PROXIES` peers and ignored otherwise; no wildcard CORS; generic 500 handler; `Path` traversal & symlink checks on `/tools`.
- `core/db.py`: All SQL statements use parameterized `?` placeholders and `PRAGMA foreign_keys = ON`.
- `core/uploads.py`: Enforces `MAX_TOOL_BYTES`, `MAX_MANIFEST_BYTES`, UTF-8 decoding, sanitized folder names, and `is_relative_to` + symlink checks.
- `dashboard/style.py`: `risk_ring` escapes `level` via `html.escape`.
