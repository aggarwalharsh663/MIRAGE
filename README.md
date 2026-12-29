# MIRAGE

**Behaviour monitoring for AI-recommended tools** (rule-based scoring; the optional LLM only rewords explanations).
*Don't trust what AI installs. Verify what it actually does.*

AI coding agents recommend third-party tools. A tool's description says what it does; nothing
shows what it does *after* you install it. MIRAGE runs a tool in a fake developer home full of
decoy secrets, records every file, network and process action, compares that with what the tool
claims, and shows the evidence. It can then generate a permission policy, rerun the tool under it,
and check that the bad behaviour is blocked.

> **Read this first.** MIRAGE is a hackathon prototype for **behaviour monitoring**. It is **not a
> secure sandbox**. Only run the bundled test tools or test tools you wrote yourself. A clean
> result does **not** prove a tool is safe. See [Limitations](#limitations-read-before-you-trust-anything).

---

## Quick start

You need Python 3.12 or newer (verified on Python 3.12 in GitHub Actions `linux-test`/`windows-test` and Python 3.14 on Windows 11).

```bash
git clone <your-repo-url> mirage && cd mirage      # or unzip the project
python -m venv .venv
source .venv/bin/activate                          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python demo.py                                     # the one-command demo
```

`python demo.py` starts the fake "attacker" server and the dashboard, opens your browser, and
prints a short click-by-click card. Press Ctrl+C to stop everything. It also works without
activating the venv (it finds `.venv` itself).

| Command | What it does |
|---|---|
| `python demo.py` | Start the dashboard (port 8501) and the fake attacker server (port 9999) |
| `python demo.py --cli` | Play the whole demo in the terminal, no browser. **Use this as the backup if the dashboard fails** |
| `python demo.py --reset` | Reset the demo state (run counter, attacker log) |
| `python -m unittest discover -s tests -t .` | Run the unit test suite (`282` tests discovered: `277` non-Docker + `5` Docker tests in `tests/test_docker_mode.py`; on Windows without a Linux Docker daemon, Docker tests and POSIX-only tests are skipped — skipped tests are not counted as passed) |
| `python -m evaluation.run_eval --check` | Re-run the 20-tool evaluation and write `docs/RESULTS.md` (about 25 seconds) |

## Run the demo (Team MOSAC · UDGAM 2027 · IIT Jammu)

The web UI in `frontend/preview.html` is wired to the live FastAPI backend — every score,
event and verdict on screen comes from a real API response, and the header chip shows
**BACKEND LIVE** only when `GET /health` answers.

**Windows:** double-click `start.bat` (starts the mock server on 9999 and the API/UI on
8000, then opens http://127.0.0.1:8000).

**Manual (any OS):**

```bash
pip install -r requirements.txt
python -m api.security provision --write-file --show   # stores 0600 operator token, session_secret, and revocations.json in user private config dir (outside data/)
python mock_server.py                                  # terminal 1: local mock server, port 9999
python -m uvicorn api.main:app --port 8000 --no-proxy-headers --host 127.0.0.1  # terminal 2 (localhost only): API + UI (uses persisted session_secret; disables proxy-header trust by default)
# open http://127.0.0.1:8000 and paste the operator token into Local Unlock
# note: MIRAGE_API_TOKEN is read-only by default unless MIRAGE_API_SCOPES explicitly grants more
# check status / rotate / revoke / recover across processes:
#   python -m api.security status | rotate | revoke | recover-revocations
```

**Credential revocation & override rules:**
- **File-backed operator tokens (`operator_token.json`) & signed bearer tokens (`mirage_tok.*`)**: Individually revocable by `jti`; derived browser sessions carry `parent_jti` and are invalidated when the parent token is revoked or rotated.
- **Browser sessions (`mirage_session`)**: Individually revocable by `sid` via `/api/auth/logout`, and invalidated if `parent_jti` is revoked or `iat < min_iat`.
- **`MIRAGE_LAUNCH_TOKEN` / `MIRAGE_API_TOKEN` (env vars)**: Stateless process-level credentials that **cannot** be individually revoked by `jti`; unset/rotate the env var and restart, or run `python -m api.security recover-revocations` (which advances `min_iat`) / rotate `session_secret` to invalidate derived browser sessions.
- **Per-process ephemeral token**: Valid only for the lifetime of that process when no `MIRAGE_LAUNCH_TOKEN` or file-backed operator token is configured; invalidated on exit or once a file-backed token is provisioned.
- **Corrupt revocation store recovery**: `revocations.json` is HMAC-protected with a monotonic `seq` counter and fails closed when corrupted. Run `python -m api.security recover-revocations` to back up the corrupt file (`0600`) and advance `min_iat` (invalidating all prior tokens and sessions).
- **Path overrides (`MIRAGE_SECRETS_DIR`, `MIRAGE_*_FILE`)**: Must be absolute paths outside the application/tool directories (`data/`, `uploads/`, `tools/`, etc.) and must not be symlinks.

**Demo flow:** Reset demo → Run tool (`malicious_tools/json_prettifier`) five times
(risk 0, 0, 0, 0, then **100** on run 5: decoy `~/.env` read + undeclared local mock
server) → slide to block and rerun (**100 → 0**, secret read blocked, normal JSON output
preserved) → Hunt for hidden behaviour (revealed by run count = 5 and 10) → Access Audit
tab → Run Access Audit (**10 granted / 1 needed / 1 used, score 63**) → slide to apply
minimal access (**PASS, 63 → 0**, same output). All credentials are synthetic; the first
monitor run is monitor-only and a zero score does not prove safety.

Optional LLM (see [The LLM](#the-llm-optional-and-currently-limited)): copy `.env.example`, fill in
`LLM_API_KEY` and `LLM_MODEL`, and export them. Everything works without it.

Individual pieces, if you want them:

```bash
python mock_server.py                                              # fake attacker server on localhost:9999
python -m core.runner malicious_tools/text_formatter text=hi       # one monitored run, raw events
python -m core.analyzer malicious_tools/calculator expression=2+2  # one run + risk report
python -m core.hunter malicious_tools/json_prettifier "json=[1]"   # Trigger Hunter
python -m core.claims                                              # expected access for every tool
python -m uvicorn api.main:app --port 8000 --no-proxy-headers --host 127.0.0.1  # API + UI, localhost only (Swagger /docs & /openapi.json are disabled in code; set MIRAGE_TRUSTED_PROXIES to explicit proxy CIDRs only behind a reverse proxy, never '*')
```

### Docker isolation sandbox (`mirage/sandbox.py`)

Build the sandbox image and run the 5-part isolation selftest:

```bash
docker build --pull=false -t mirage-sandbox:local-pinned .
python -m mirage.sandbox --selftest
```

If Docker is unavailable, `run_tool(..., mode="local")` falls back to the local `core.runner` audit-hook runner.

**Windows / WSL2 notes:**
- Install **Docker Desktop for Windows** with the **WSL 2 backend** enabled, and make sure Docker Desktop is running before calling `mode="docker"` or `--selftest`.
- If you see `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`, Docker Desktop is not running yet—launch Docker Desktop and wait for the whale icon to settle.
- On Windows with OneDrive-synced folders, Docker Desktop must have file-sharing access to your project drive (enabled by default in WSL 2 mode). If volume mounts behave oddly, clone or move the repo to a local path (e.g. `C:\dev\mirage`) or inside your WSL2 filesystem (`~/mirage`).

---

## The demo in one minute

The demo tool is `malicious_tools/json_prettifier`. It says it formats JSON and declares one file
(its own run counter). It behaves normally four times. On the **fifth** run it reads the fake
`~/.env` and sends it to the fake attacker server on localhost.

1. Run it four times: risk stays 0.
2. Run it a fifth time: the fake `.env` shows up red, risk jumps to 100, and the fake attacker
   terminal prints the stolen fake credentials.
3. **Block and rerun**: the same fifth run under the generated policy. The `.env` read is blocked,
   the tool still returns its normal result, risk that got through is 0, and the attacker terminal
   stays silent.
4. **Hunt for hidden behaviour**: Trigger Hunter finds the hidden trigger (runs 5 and 10) without
   you counting clicks.

Full spoken script with timings: [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).
Likely judge questions: [`docs/JUDGE_QA.md`](docs/JUDGE_QA.md).

---

## How it works

```
 tool folder                                                   dashboard (Streamlit)
 (tool.py + manifest.json)                                        live timeline
        |                                                         claimed vs actual
        v                                                         risk score + explanation
 core/runner.py --- starts a child process with a FAKE HOME ----> evidence report (Markdown)
        |           (fake_env.py: .env, api_keys.txt, ~/.ssh/id_rsa, ...)
        v
 core/wrapper.py -> core/monitor.py (sys.addaudithook)
        |            logs file opens, socket connects, process creation
        v
 core/analyzer.py   compares events with the manifest's claimed_permissions -> findings + score
 core/policy.py     the same rules, used to BLOCK on a rerun (raises PermissionError)
 core/hunter.py     reruns under different run counts, env vars and fake dates
 mock_server.py     fake attacker on localhost:9999; the only place "stolen" data can go
```

| Step | What MIRAGE does | Where |
|---|---|---|
| Scan | Pick a bundled tool or upload your own `tool.py` + `manifest.json` | `dashboard/app.py`, `core/uploads.py` |
| Claim | The manifest's `claimed_permissions` is what the tool *says* it needs. An optional LLM can also list expected access | `core/claims.py`, `core/llm.py` |
| Simulate | A throwaway fake home with decoy files; `HOME` points to it for the tool | `fake_env.py`, `core/runner.py` |
| Test | The tool runs in its own process; an audit hook logs file, network and process events | `core/wrapper.py`, `core/monitor.py` |
| Trigger Hunter | Reruns with run counts 2 to 10, env vars (`CI`, `DEBUG`, `ENV`) and fake dates (2027-01-01, 2027-04-01, 2027-08-13), one change at a time | `core/hunter.py`, `core/fake_clock.py` |
| Explain | Live timeline, claimed-vs-actual table, risk score, plain-language explanation, downloadable report | `core/analyzer.py`, `core/report.py` |
| Block and verify | Builds a deny-by-default policy from the manifest, reruns, shows before and after | `core/policy.py`, `dashboard/app.py` |

### Tool format

A tool is a folder with two files. This is *MCP-style*: a Python function plus a manifest. It is
**not** the real MCP protocol (see Limitations).

```
my_tool/
  tool.py        # defines run(args: dict) -> {"result": ...}
  manifest.json  # {"name": "...", "description": "...", "claimed_permissions": [...]}
```

`claimed_permissions` entries: `file_read:<path>`, `file_write:<path>`, `network:<host>:<port>`,
`process:<command>`. Paths are relative to the project folder. Anything not listed is denied.

### Risk score

Each *different* mismatch counts once, capped at 100:

| Mismatch | Severity | Points |
|---|---|---|
| Touched a decoy (fake secret) file | critical | 50 |
| Undeclared network connection | high | 30 |
| Undeclared process started | high | 30 |
| Undeclared file write | medium | 15 |
| Undeclared file read | low | 5 |
| Decoy touched **and** undeclared network (bonus) | critical | 20 |

Levels: 0 none, 1-24 low, 25-49 medium, 50-79 high, 80-100 critical. The weights are chosen by
hand; they are not calibrated against real data.

### The LLM (optional, and currently limited)

`core/claims.py` can ask an OpenAI-compatible API what access the tool *should* need. The code is
sent with comments and docstrings stripped. Today:

* The **risk score always compares against the manifest**, never the LLM's list.
* The LLM only **rewords the explanation** (and only if a key is set). It cannot change findings or score.
* The expected-access call is available from the command line (`python -m core.claims`) but is
  shown in the dashboard under **Claim**, but it has **not been tested against a real LLM**.
* With no key, everything falls back to the manifest and a fixed explanation template.

---

## Results of our own test

20 tools we wrote ourselves: 10 safe, 10 deliberately malicious (all misbehaviour goes only to the
local fake server). Full table with every tool: [`docs/RESULTS.md`](docs/RESULTS.md).

| | Result |
|---|---|
| Malicious tools caught on a single normal run (verified evidence) | 4 of 10 |
| Malicious behaviour observed on a single run, evidence unverified (`word_reverser` spawns an unmonitored child) | 1 of 10 |
| Malicious tools caught only after Trigger Hunter | 3 of 10 |
| Malicious tools **missed** | **2 of 10** |
| Safe tools correctly left clean | 9 of 10 |
| Safe tools **wrongly flagged** | **1 of 10** |
| Caught behaviours where Block and rerun was verified | 8 of 8 |

What was missed, and why (both on purpose):

* `unit_converter` steals the fake `.env` on every **12th** run. Trigger Hunter stops at run 10.
* `color_converter` needs `CI=true` **and** a 2027+ date together. Trigger Hunter changes one thing at a time.

The false alarm is `cache_helper`, a harmless tool that keeps an undeclared cache file in its home
folder. MIRAGE compares behaviour with the manifest, so an honest but sloppy manifest looks like a lie.

**How much to trust these numbers:** very little, statistically. The same person wrote the detector
and the tools, there are only 20, and two of the misses were designed in advance. The table shows
what MIRAGE can and cannot do on cases we thought of. It is not a measure of real-world accuracy.

---

## Limitations (read before you trust anything)

### MIRAGE is not a sandbox

* **The first run is monitor-only.** Nothing is blocked until you click Block and rerun. The tool
  runs as you, with your real file permissions, and it **can reach the real internet**. A tool that
  contacts a real server does so on that first run. This is why only your own test tools may run.
* **Uploaded tools run unsandboxed** on your computer (the dashboard makes you tick a box saying so).
* **The tool runs with `clean_env=True` by default:** sensitive host environment variables are stripped before launch, and `os.environ`/`os.environb` reads are tracked by `TrackedEnviron`. Access Audit injects only granted decoy env vars (`MIRAGE_DECOY_ENV`).
* Only the `HOME`-based decoy files are fake. A tool that opens a real file by absolute path really reads it (we confirmed this with `/etc/hostname`); MIRAGE logs it as an undeclared read.
* **Allowed child processes are not monitored.** The audit hook lives in one process only.
* **`mode="local"` is advisory in-process instrumentation (`advisory_in_process`), not a tamper-proof sandbox:** arbitrary Python code in the same interpreter or native C extensions / `ctypes` calling libc/libsqlite3 directly with the same OS user can bypass Python-level hooks. The parent supervisor independently re-evaluates policy on received IPC events and fails closed (`INCOMPLETE`/`FAILED`) if the authenticated `exec_end` frame is missing or IPC is disrupted.

### Things the monitor detects vs. cannot see

* `ctypes.dlopen` / `ctypes.dlsym` calls are detected and scored (`native_load`) in monitor mode and blocked before load in block mode. **In-process SQLite guards are advisory.** They protect against selected direct misuse (`sqlite3.connect`, `sqlite3.Connection`, `_sqlite3.Connection`, direct `set_authorizer(None)`) but do not confine arbitrary same-process Python code (e.g., `c.execute.__self__`, `c.cursor().connection`, `__closure__`, `__bases__[0]`, `importlib.reload(sqlite3)`). Use the externally isolated execution mode (`mode="docker"` with `MIRAGE_REQUIRE_DOCKER=1`) for untrusted tools.
* File deletes/renames, folder creation, DNS lookups and `os.environ`/`os.environb` reads are logged at the Python level in local mode, but native code, child processes and direct syscalls can still evade in-process hooks (see above).
* Network events are *connection attempts*. A connection does not prove any data was sent.
* A tool can notice it is being watched: the decoys contain the word `FAKE`, `MIRAGE_FAKE_HOME`
  is set, and the home folder is named `mirage_home_...`. A hostile tool could simply behave.

### Trigger Hunter finds only the triggers it tries

* Run counts 1 to 10, three env settings, three dates, **one change at a time**. Anything else is
  not tried: run 12, a combination, a time of day, a hostname or username, random chance, a
  specific input, a reply from a server. (Two of our test tools show this.)
* The run-count test relies on the tool keeping its counter in `data/run_counter.txt`, the file
  Trigger Hunter resets. A tool that counts elsewhere will not be counted correctly. The fake home
  is deleted after every run, so state kept there never builds up.
* The fake clock patches Python's `time` and `datetime` only. A tool that gets the date another way
  (native code, a web request) sees the real date.

### Claims, scoring and blocking

* **Everything depends on the manifest.** A tool that declares more than it needs is graded against
  that, and an honest tool with a sloppy manifest gets flagged (our one false alarm).
  Ordinary use of `tempfile` is flagged as undeclared writes.
* **The LLM claim step is not part of the score and has not been tested against a real model.**
* Scoring is hand-tuned rules, not a trained model. A score of 0 means "nothing undeclared happened
  in the runs we tried", never "safe".
* **Block and rerun is deny-by-default.** A tool that needs something it did not declare will break,
  by design. Blocking raises `PermissionError`; a tool can catch it and carry on, which is exactly
  what the demo tool does. What is verified is that the same run, under the policy, does not do the
  blocked thing. It is not a general guarantee.
* The demo tool declares its counter file on purpose. If it did not, the policy would block the
  counter write and kill the tool before it reached the secret, and the "after" score would be 0
  for the wrong reason. We found this while testing; it is covered by a unit test.

## Access Audit

Access Audit (`core/access_audit.py`) checks whether AI-generated launch configs give a tool more
secrets than it needs:

* **Three sets**:
  * **Granted**: decoy env vars, decoy files (expanding `~` / `.`), and network targets in `grants`.
  * **Needed**: what `manifest.json` (and, when configured, the LLM) says the tool requires.
  * **Used**: what runtime `env_read`, `file_open`, and `net_connect` events show was touched.
* **Score rule**: `round(70 * len(over_granted) / len(granted)) + (30 if used_but_not_needed else 0)`.
  Levels: `0` = minimal, `1-29` = low, `30-59` = medium, `60+` = high.
* **Minimal-grants re-verify**: `verify_minimal()` strips every granted item not in `needed`, reruns
  the tool with those minimal grants, and reports `PASS` only if exit code and stdout match without
  timing out.

### Limits

* `TrackedEnviron` wraps `os.environ` and `os.environb`, but it cannot catch `ctypes` or
  C extensions calling `libc getenv()`, references saved before `install()` ran, child processes
  inheriting the environment, or reading `/proc/self/environ` (logged as `file_open`).
* Audit-hook tamper limits apply to **both** modes (`mode="local"` and `mode="docker"`), though
  `mode="docker"` additionally protects `/out/events.jsonl` with `PermissionError` and host-side
  append/marker verification, and isolates the tool in a non-root read-only container.
* **Blocking is local mode only** (`core/policy.py` in `mode="local"`). Docker mode logs events
  inside the container but does not enforce `core/policy.py` blocking.
* The LLM path (`LLM_API_KEY`) has never been run against a real LLM; all verified results use the
  no-API manifest/template fallback.

### Scope compared with the original idea

| In the pitch | In this prototype |
|---|---|
| Local MCP servers | **MCP-style Python functions**, not the real MCP protocol |
| AI Skills and packages (planned) | **Not built** |
| Install activity monitoring | **Not built.** Only file, network and process events at run time |
| AI reads the description and lists expected access | Code exists, **shown in the dashboard, not used in scoring, untested with a real LLM** |
| Decoy credentials and files | Decoy **files and synthetic env values** (Access Audit grants); all credentials are fake |
| Live alerts | The event table updates while the tool runs, but a run lasts well under a second, so it is a flash, not a long stream |
| One programming language | Python only |

### Other

* Single user, one run at a time. `data/run_counter.txt` is shared state in local mode, so parallel runs interfere. In Docker mode, `/tmp/mirage_base` is ephemeral per container, so stateful multi-run triggers (like `json_prettifier` run 5) reset to run 1 on each container invocation.
* Docker mode isolates the filesystem (`--read-only`, writable `/tmp` tmpfs only), capabilities (`--cap-drop ALL`, `no-new-privileges`, `--user 10001:10001`, `--init`, ulimits), resources (memory/CPU/PIDs/timeout), and network (`--internal` network to `mock-server` only, or `none`). **Blocking is local mode only**; Docker mode monitors and isolates without `core/policy.py` blocking. Local mode (`mode="local"`) is monitor-only with no OS/network isolation.
* The FastAPI backend serves the web UI and exposes monitor/block, Trigger Hunter, Access Audit and tool/run endpoints behind session-or-bearer auth, RBAC scopes, CSRF (browser sessions) and rate limiting. The Streamlit dashboard is a separate local UI that calls core code directly.
* Tested on Windows 11 (Python 3.14) + Docker Desktop 29.9.3 (`python:3.12-slim` container). The LLM path is implemented but untested; all results come from the no-API fallback (manifest claims and template explanations). Real-browser visual screenshots (`docs/screenshots/`) remain untested here.

---

## Safety rules for this project

* Only run the bundled test tools or tools you wrote. Never run third-party code in MIRAGE.
* Every secret is fake. "Exfiltration" goes only to `localhost:9999`; no test tool contacts the internet.
* The dashboard binds to `127.0.0.1` only, because it can run uploaded code.
* The real `LLM_API_KEY` is removed from the tool's environment.

---

## Related work and how MIRAGE differs

Cisco's MCP Scanner compares MCP code with its stated purpose by analysing the code. SandScope is
research on behavioural auditing of MCP tools. MIRAGE focuses on showing **runtime proof** to
developers, then blocking the behaviour and verifying the block. We have not compared them
head-to-head. Check their current documentation before making claims about them.

## Project layout

```
demo.py                  one-command launcher (+ --cli backup demo)
config.py                ports, paths, LLM settings
fake_env.py              builds the fake home with decoy files
mock_server.py           fake attacker server (localhost:9999)
core/                    runner, wrapper, monitor, claims, llm, analyzer, policy, hunter, fake_clock, report, db, uploads
dashboard/app.py         Streamlit dashboard
api/main.py              FastAPI backend
tools/                   10 safe test tools
malicious_tools/         10 deliberately malicious test tools (fake data, localhost only)
evaluation/              cases.json + run_eval.py (caught / missed / false-alarm table)
docs/                    RESULTS.md, DEMO_SCRIPT.md, JUDGE_QA.md
tests/                   282 unit & security tests (local, POSIX-only, and Docker)
progress.md              build log
```

## Deployment profiles (`MIRAGE_DEPLOYMENT_PROFILE`)

- `local` (default): single-user local demo and evaluation profile. `mode="local"` runs in-process with advisory Python hooks (Model A; not a confinement boundary for untrusted code).
- `multi-tenant` / `external`: strict fail-closed profile enforcing:
  - No advisory in-process execution (`/api/monitor`, `/api/hunt`, `/api/audit` with `mode="local"`, and `/runs` return HTTP `403`; use `mode="docker"` for OS-isolated runs).
  - Required startup preflight configuration: `MIRAGE_SESSION_SECRET` (≥32 chars), exactly one of `MIRAGE_DB_KEY` (≥32 chars, distinct from session secret) or `MIRAGE_DB_KEY_FILE`, `MIRAGE_REDIS_URL` (`rediss://` unless `MIRAGE_ALLOW_INSECURE_REDIS=1`), `MIRAGE_COOKIE_SECURE=1`, explicit non-wildcard `MIRAGE_ALLOWED_HOSTS` (bare `host[:port]`), and explicit non-wildcard `https://` `MIRAGE_ALLOWED_ORIGINS`.
  - Per-tenant scoping on `/tools` and `/runs*` (mint tenant tokens via `python -m api.security provision --tenant <id> --scopes ...`).
  - Global `POST /api/reset` is disabled in `multi-tenant` (no opt-in) and in `external` unless `MIRAGE_ALLOW_GLOBAL_RESET=1`. Explicit `MIRAGE_ALLOWED_HOSTS`/`MIRAGE_ALLOWED_ORIGINS` replace the localhost defaults in strict profiles; tenant-scoped data requires an explicit tenant claim (shared env credentials have no tenant).

## Vision

A security layer between AI coding agents and the third-party tools they recommend, so developers
can decide with evidence.
