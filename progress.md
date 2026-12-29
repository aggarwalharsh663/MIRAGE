# MIRAGE progress (paste this into a new chat and attach the code)

## Project
Tests MCP-style Python tools in a fake dev environment, monitors actual behaviour,
compares with claims, blocks risky behaviour.

## Rules
- Python only. Monitoring via sys.addaudithook (local mode); Docker mode
  (`mirage/sandbox.py`) was added later for isolation — see Hardening Pass.
  (The original "no Docker" rule is superseded.)
- Behaviour monitoring, not a secure sandbox. Only my own test tools run.
- Fake credentials only. "Exfiltration" goes only to a localhost mock server.
- FastAPI, Streamlit, SQLite, LLM key from env var LLM_API_KEY, plus no-API fallback.
- Build only what each prompt asks. Explain every file simply. Give test commands
  after each stage. Use tokens efficiently. Keep this file updated.

## Decisions
- Each tool runs in a separate child process (audit hooks cannot be removed).
- First run is monitor-only; blocking happens on the policy rerun. A spawned
  child process is unmonitored, so such a run's evidence fails verification
  (`unmonitored_child_process`) even though the spawn itself is observed.

## Done
- Stage 1: skeleton, config, /health endpoint, blank dashboard.
  Empty stubs: core/*.

- Stage 2: tools/ (text_formatter, calculator, note_saver, json_prettifier) and
  malicious_tools/ (text_formatter reads fake_env/.env; calculator posts input to
  localhost:9999; json_prettifier leaks fake .env every 5th run, counter in
  data/run_counter.txt). Each is <name>/tool.py with run(args)->dict + manifest.json.
  MOCK_PORT is now 9999.

- Stage 3: fake_env.py (create()/destroy() temp fake home), mock_server.py
  (localhost:9999, logs to data/mock_server.log), tests/test_fake_env.py.
  Old fake_env/ and mock_server/ folders removed. Malicious tools read
  config.FAKE_HOME (env var MIRAGE_FAKE_HOME); the runner must set it and must
  set it BEFORE the tool imports config.

- Stage 4: core/runner.py run_tool(dir, args) -> {result, error, events, log};
  core/wrapper.py (child); core/monitor.py (audit hook, JSON lines: time, event
  file_open|socket_connect|process_create, target, decoy, mode for files).
  Logs in data/logs/. Test: tests/test_monitor.py. Log only, no blocking yet.

- Stage 5: core/db.py (SQLite data/mirage.db: tools, runs, events);
  api/main.py: POST /tools {path}, POST /runs {tool_id,args}, GET /runs,
  GET /runs/{id}, GET /runs/{id}/events. Only folders in tools/ and
  malicious_tools/ can be submitted. Test: tests/test_api.py (needs httpx).

- Stage 6: core/claims.py expected_access(dir) -> {source, files:[{path,access}],
  network, processes}; core/llm.py (OpenAI-compatible; env LLM_API_KEY, LLM_MODEL,
  LLM_BASE_URL). Comments/docstrings are stripped before sending code.
  Test: tests/test_claims.py. Real LLM call NOT yet tested.
  Not yet stored in the DB or exposed in the API.

- Stage 7: core/analyzer.py analyze(manifest, dir, events) -> {score, level,
  findings[{rule,severity,points,title,subject,evidence}], explanation,
  explanation_source}. Compares with manifest claims (not the LLM's expected
  access). Score rule is in the file's docstring. Test: tests/test_analyzer.py.
  Not yet stored in the DB or exposed in the API. No blocking yet.

- Stage 8: dashboard/app.py (pick/upload, live timeline, claimed-vs-actual,
  score, explanation, Markdown report; decoy rows red). core/uploads.py (saves to
  uploads/), core/report.py, analyzer.compare(), run_tool(on_event=...).
  Dashboard calls core directly (not the API) and saves runs to SQLite.
  .streamlit/config.toml binds to 127.0.0.1. Test: tests/test_dashboard.py.
  No blocking yet.

- Stage 9: core/policy.py build()/check() (shared by scoring and blocking);
  monitor raises PermissionError and logs blocked=true; run_tool(policy=...);
  dashboard "Block and rerun" (restores run_counter first) with before/after.
  Event targets show the fake home as ~. Test: tests/test_policy.py.
  Not blocked: delete/rename/mkdir, ctypes and other bypasses. API has no
  blocking endpoint.

- Stage 10: core/hunter.py hunt(dir, args) -> {revealed_by, rows}: repeats runs
  2-10, then env vars and fake dates (one change at a time, vs run 1);
  core/fake_clock.py; run_tool(extra_env=, fake_date=); dashboard button.
  Resets data/run_counter.txt and restores it after. Test: tests/test_hunter.py.

## Next
- Real-browser screenshots (docs/screenshots/) and a live LLM call are still untested.

- Final: 20 test tools, evaluation/, demo.py, docs/, backup video added. Real LLM still untested.
- Access Audit done: core/access_audit.py, env_read tracking (core/monitor.py),
  ai_generated_setup.py, dashboard Access Audit tab, mirage/sandbox.py (run_tool).
  47 tests pass (local mode). Top-level runner.py renamed container_runner.py
  (Docker only; the host runner is core/runner.py). Untested: Docker mode, real LLM.

## Verified & Fixed (Final Pass)
- Docker mode verified on Windows 11 + Docker Desktop 29.9.3 (`mirage-sandbox:latest`):
  `python -m mirage.sandbox --selftest` passed 5/5 (internet blocked, non-/tmp writes blocked,
  decoy read logged, mock-server received fake secret, timeout killed infinite loop).
- Fixed `container_runner.py` to read `sample_args` from `/tool/manifest.json`, create
  `/tmp/mirage_base` for tools like `json_prettifier`, wrap `keys/items/values/iter/copy`
  (`*ALL*`), and format stdout identically to `core/local_run.py`.
- Verified `env_probe` (local vs docker match), `malicious_tools/` (`text_formatter`,
  `calculator`, `json_prettifier`), and `ai_generated_setup` in docker mode (`PASS`, score 63 -> 0).
- Verified `demo.py --cli --fast` and 47/47 unit tests on Windows 11 (Python 3.14).
- Verified LLM wrong-key fallback (`manifest`, `HTTPError`) and comment/docstring stripping.
- Still untested: live `LLM_API_KEY` call (no key exported; all results use the no-API
  manifest/template fallback) and real-browser screenshots.

## Hardening Pass (Verified)
- `docs/SECURITY.md` & `docs/AUDIT.md`: Threat model + full audit of API, mock_server,
  dashboard, db, report, uploads, start.bat, requirements.txt; all high/med findings fixed.
- Docker hardening (`Dockerfile`, `container_runner.py`, `mirage/sandbox.py`, `.dockerignore`):
  digest-pinned base image, `--user 10001:10001`, `--memory-swap`, `--init`, `--ulimit`,
  `0600` `--env-file`, strict grants validation, parsed `(host, port)` mock-server check,
  `/out/events.jsonl` tamper protection + host verification, 5 MB events / 1 MB stdout caps,
  separated `stdout`/`stderr`, deleted `_convert_local_event`. `mirage.sandbox --selftest` 8/8.
- Local safety & Access Audit (`core/access_audit.py`, `core/local_run.py`, `dashboard/app.py`):
  prompt-injection defense (`<UNTRUSTED_TOOL_CODE>` + advisory `llm_extra` finding),
  `env_read` repeat counts, `verify_minimal` Trigger Hunter second pass, `unknown` level on
  failed start, explicit opt-in for uploaded tools in `mode="local"`, `exit_code=124` on
  timeout, and clear "blocking is local mode only" messaging.
- Supply chain: `requirements.txt` pinned, `requirements-dev.txt` added, `pip-audit` run.

## Security Remediation Pass (Tasks 1–8)
- API auth, RBAC, CSRF & narrow tool allowlist (`api/security.py`, `api/main.py`).
- Local policy & filesystem bypass fixes: `os.rename`, `os.link`/`symlink`, `os.listdir`/`scandir`, DNS hooks, `os.environb` (`core/monitor.py`, `core/policy.py`).
- Manifest self-authorization prevention & fail-closed trusted policy (`core/policy.py`).
- Supervisor-owned HMAC-SHA256 evidence chain (`core/evidence.py`, `core/runner.py`).
- Centralized secret redaction & default `clean_env=True` allowlist (`core/redact.py`, `core/runner.py`, `core/access_audit.py`).
- Cross-platform process-tree containment & timeout termination (`core/proctree.py`, Win32 Job Objects / POSIX `pgid`).
- Concurrency-safe counters & SQLite WAL locking (`core/counter.py`, `core/db.py`), ASGI streaming request-size limits (`api/main.py`), and atomic non-overwriting uploads (`core/uploads.py`).
- Execution state machine (`api/main.py`, `frontend/preview.html`) preventing pre-run block slider fabrication.
- Dependency audit: `pillow 13.0.0` (transitive via `streamlit==1.68.0`) has open advisory `GHSA-rr9w-vmjp-9cg9` (`CVE-2026-137940`) with no upstream fix on PyPI yet; `ImageMath` and untrusted TIFFs are not used at runtime.
- Test suite at the time of that pass: `119` tests total (historical; the suite has since grown — see README for the current count). `tests/test_docker_mode.py` requires a Linux Docker daemon and is marked `SKIPPED` when unavailable; `test_posix_dirfd_symlinks_and_sensitive_path_blocking` is POSIX-only.
- Security & lifecycle hardening: FastAPI `lifespan` startup/shutdown, private user-config secret storage outside `data/` (`session_secret`, `operator_token.json`, `db_key`, `evidence_key`, `evidence_keyring.json`, `revocations.json`), monotonic token/session scopes (`MIRAGE_API_TOKEN` read-only by default), cross-process revocation/rotation, H2–H6 & M6–M8 controls.

## Evaluation (current, regenerated)
- `python -m evaluation.run_eval --check` regenerates `docs/RESULTS.md` from
  the 20 self-written tools: 4/10 malicious caught on one run with verified
  evidence, 1/10 (`word_reverser`) observed but evidence unverified
  (unmonitored child; counted separately, never as a verified catch),
  3/10 only after Trigger Hunter, 2/10 missed, 9/10 safe clean, 1 false
  alarm, block-and-rerun verified 8/8 (block reruns themselves verified).
  Earlier "5/10 single-run, 8/10 caught" wording folded the unverified
  `word_reverser` run into the verified count and is superseded.
