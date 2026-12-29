# MIRAGE: likely judge questions

Short answers you can say in 15 to 30 seconds. Where a question exposes a weakness, the honest
answer is given: judges respect "we measured it and here is the limit" far more than a bluff.
Numbers come from `docs/RESULTS.md` (20 self-written tools; re-run with `python -m evaluation.run_eval --check`).

## The basics

**1. In one sentence, what is it?**
Mirage runs a tool in a fake developer environment with decoy secrets, records what it really does, compares that with what it claims, shows the evidence, then blocks the bad behaviour and checks the block works.

**2. Who is it for, and what problem does it solve?**
Developers who let an AI coding agent install third-party tools. Today they can read a description but cannot cheaply see runtime behaviour, especially delayed behaviour that only appears later.

**3. Is this a sandbox?**
No, and we say so on the first screen. It is **behaviour monitoring**. The first run is monitor-only and runs with the developer's real permissions, so we only run our own test tools. Blocking happens on the rerun.

**4. Why not Docker or a VM?**
Docker mode now exists (`mode="docker"`, see Q32) for isolation, but the demo's verify-the-block loop is local-mode only: Docker mode logs, attests and isolates, it does not run the `core/policy.py` blocking rerun. The point of the project is the evidence and the verify-the-block loop, not isolation alone.

**5. Is it really MCP?**
Not yet. The tools are **MCP-style Python functions** with a manifest (`run(args)` plus `claimed_permissions`). We did not implement the MCP protocol. Supporting real local MCP servers is the planned first extension.

## How it works

**6. How does the monitoring work?**
Each tool runs in its own child process. Python's `sys.addaudithook` logs every file open, socket connect and process creation. An audit hook cannot be removed once installed, which is why each run gets a fresh process.

**7. How is a "decoy" different from a normal file?**
`HOME` points to a throwaway fake home with a fake `.env`, `api_keys.txt` and SSH key. A legitimate formatter has no reason to open them, so touching one is a strong signal. Decoy contact is worth 50 points; decoy plus an undeclared network connection adds a bonus.

**8. How is the risk score computed? Does the AI decide it?**
No. It is fixed rules: each different mismatch between the manifest's claimed permissions and the logged events adds points, capped at 100. The weights are hand-chosen, not calibrated. The LLM only rewords the explanation and cannot change the score.

**9. What does the LLM actually do?**
Two optional things. It can list the access a tool *should* need (`python -m core.claims`) and it can word the explanation. Honest status: it never changes the runtime risk score, but in Access Audit an LLM-suggested extra need (`llm_extra`) adds 20 points to that score (Q29), and it is **not tested against a real model**. The demo works fully without any API key.

**10. What if the tool's code tries to trick the LLM (prompt injection)?**
Comments and docstrings are stripped before code is sent, the prompt says the code is untrusted data, and the LLM never decides the score, so the worst case is a poorly worded explanation. We have not red-teamed this.

**11. What is Trigger Hunter?**
It reruns a tool under different conditions to wake delayed behaviour: run counts 2 to 10, env vars `CI`, `DEBUG`, `ENV`, and three fake dates (2027-01-01, 2027-04-01, 2027-08-13). It changes one thing at a time and compares with a normal first run.

**12. How does the fake date work?**
It patches Python's `time` and `datetime` inside the tool's process only. A tool that gets the date another way (native code, a web request) would see the real date.

**13. How do you know the block works?**
We rerun the *same* scenario under the generated policy and check that the offending event is blocked, that none of that behaviour got through, and that the block rerun's own evidence verifies. In `docs/RESULTS.md` this passed for **8 of 8** behaviours — the 7 verified catches plus `word_reverser`, whose first-run evidence was unverified (Q15) but whose block rerun verified. It verifies that run, not every possible run.

**14. Doesn't blocking just break the tool?**
The policy is deny-by-default from the manifest, so a tool that needs something it did not declare will break; that is by design. In the demo the tool still returns its normal result because it handles the denied read. One more honest detail: the demo tool declares its counter file. If it did not, the block would kill it at the counter write and the "after" score would be 0 for the wrong reason. We found that while testing and added a unit test.

## Results and honesty

**15. How well does it work?**
On our own 20 tools: **7 of 10 malicious caught with verified evidence** (4 on a normal run, 3 only after Trigger Hunter), **1 more (`word_reverser`) whose hidden process was observed but whose evidence chain failed** because the child process is unmonitored — counted separately in `docs/RESULTS.md`, not as a verified catch — **2 missed**, **9 of 10 safe tools clean, 1 false alarm**.

**16. What did it miss, and why?**
Both on purpose. One tool attacks on the 12th run (Hunter stops at 10). The other needs two conditions together (`CI=true` and a 2027 date); Hunter changes one thing at a time. A real attacker can pick run 1000. Raising the limit helps against honest-effort tricks, not against a determined attacker.

**17. What was the false alarm?**
A harmless tool that keeps an undeclared cache file. Mirage compares behaviour with the manifest, so a sloppy manifest looks like a lie. Any undeclared write is liable to be flagged the same way.

**18. Are 20 tools enough? Isn't this biased?**
No and yes. The same person wrote the detector and the tools, and two misses were designed. It is a demonstration of what the system can and cannot do, not a benchmark. We published the misses ourselves rather than hide them.

**19. Could a malicious tool detect Mirage and behave?**
Yes. The decoys contain the word `FAKE`, an env var `MIRAGE_FAKE_HOME` is set, and the home folder is named `mirage_home_...`. A hostile tool could check for these. Making the fake environment indistinguishable is future work.

**20. What can't it see?**
`mode="local"` is advisory in-process instrumentation, not an OS sandbox. It **does** log file deletes, renames, folder creation, `dir_fd`, `dup`/`dup2`/`dup3`, `sqlite3.connect`, DNS lookups, and `os.environ`/`os.environb` reads (with sensitive host env vars stripped by default), and detects/blocks `ctypes.dlopen`/`dlsym`. However, pre-loaded native C extensions or direct libc/libsqlite3 calls running with the same OS user remain outside Python's enforcement boundary. Use Docker mode for OS-level isolation.

**21. Does a score of 0 mean the tool is safe?**
Never. It means nothing undeclared happened in the runs we tried. The README and the evidence report both say so.

## Product and positioning

**22. How is this different from Cisco's MCP Scanner and SandScope?**
As we understand them: Cisco's scanner analyses MCP code against its stated purpose, and SandScope is research on behavioural auditing of MCP tools. Mirage's focus is **runtime proof shown to the developer, then blocking and verifying the block**. We have not benchmarked against them, so we do not claim to be better, only to emphasise a different step. (Check their current docs before the event.)

**23. Does any data leave my machine?**
Only if you set an LLM key, in which case the tool's code (comments stripped) goes to that provider. Without a key nothing is sent. The "stolen" data in the demo is fake and goes only to `localhost:9999`. Your real `LLM_API_KEY` is removed from the tool's environment.

**24. Why Python audit hooks?**
They are built in, need no root or Docker, and see many file, socket and process events for pure-Python tools (not reliably against native code or child processes). The cost is that native code can bypass them (question 20), which is why a production version would use OS-level isolation.

**25. Would developers actually use it?**
The path we imagine: the agent proposes a tool, Mirage runs it, and the developer sees an evidence report before approving. Whether the friction is acceptable is something we have not tested with real users.

**26. What would you build next?**
In order: run Mirage *inside* a real sandbox (container or VM) so the first run is safe; support real MCP servers; wire the LLM claim step in and test it; many more test tools and a harder Trigger Hunter (more runs, combined conditions); then Skills and packages.

**27. What is the most important thing you learned?**
Testing found a real bug in our own demo: the "block" looked perfect because the tool crashed before reaching the secret. Verifying that the *right* thing was blocked, not just that the score dropped, is the core idea of the project.

## Access Audit & Docker Sandbox

**28. What does Access Audit do?**
It checks whether AI-generated launch code gave a tool more secrets than it needs by comparing three sets: **Granted** (from the `grants` dict), **Needed** (from the manifest and optional LLM), and **Used** (from runtime `env_read`, `file_open`, and `net_connect` events).

**29. How is the Access Audit score calculated?**
`score = round(70 * len(over_granted) / len(granted)) + (30 if used_but_not_needed else 0)`, plus 20 if the LLM claims the code needs more than the manifest (`llm_extra`), capped at 100. Over-granting alone can push a tool into "high" (e.g. 9 of 10 unused secrets = 63), while touching anything unneeded adds a flat 30-point penalty. If the run's evidence is unverified, the level is reported as `unknown` and the score as a lower bound, not as "minimal".

**30. What happens if the LLM is wrong (or offline)?**
The LLM only suggests the **Needed** set and never touches findings or scores. If `LLM_API_KEY` is missing, wrong, or returns invalid JSON, MIRAGE falls back to `manifest.json` (`source: "manifest"`) without crashing, and the minimal-grants rerun verifies the tool still works.

**31. What can environment-variable tracking NOT catch?**
`TrackedEnviron` wraps both `os.environ` and `os.environb` (with sensitive host env vars stripped by default), and the parent supervisor owns the HMAC-signed evidence log over authenticated IPC (failing closed to `INCOMPLETE`/`FAILED` if IPC is disrupted or `exec_end` is missing). However, it cannot catch `ctypes` or C extensions calling `libc getenv()`, references saved before `install()` ran, or allowed child processes inheriting the environment. In `mode="local"`, enforcement is still advisory in-process instrumentation rather than a secure OS sandbox.

**32. How is Docker mode different from local mode?**
`mode="local"` runs the tool in a child process with `sys.addaudithook` installed in that same process as the tool (`enforcement_mode: "advisory_in_process"`, `sqlite_confinement: "advisory_in_process"`; forked child processes are unsupported for IPC monitoring). **In-process SQLite guards and blocking (`core/policy.py`) are advisory.** They protect against selected direct misuse but do not confine arbitrary same-process Python code. Use the externally isolated execution mode (`mode="docker"` with `MIRAGE_REQUIRE_DOCKER=1`) for untrusted tools. `mode="docker"` runs the tool in a digest-pinned `python:3.12-slim` container with `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, a default-deny `SCMP_ACT_ERRNO` seccomp allowlist (`mirage/seccomp-profile.json`), `--init`, memory/CPU/PID/ulimit caps, least-privilege `/out` (`0o700`/`0o600`, read via `dir_fd`/`O_NOFOLLOW`/`fstat`), host-only HMAC-SHA256 evidence attestation stored outside `/out` (`events.evidence.jsonl` bound to `run_id`, nonce, and `events_sha256` without exposing the host key to the container), and an `--internal` network containing only a per-run `mock-server` container (no route to the internet). Docker mode logs, attests, and isolates but does not run `core/policy.py` blocking.

**33. Why is the minimal-grants check a fair test?**
Because shrinking permissions on paper is easy to get wrong. `verify_minimal` strips every secret not in `needed`, reruns the tool with those minimal grants, and only reports **PASS** if the exit code and stdout match the original run without timing out.
