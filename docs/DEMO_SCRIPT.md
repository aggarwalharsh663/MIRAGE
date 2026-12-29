# MIRAGE: 3-minute demo script

Total speaking time about 3:00. Spoken lines are in quotes; **bold** is what you click.
Every number below was produced by the real code (see `docs/RESULTS.md`).

## Before you go on stage (5 minutes)

1. `source .venv/bin/activate` (or skip: `python demo.py` finds `.venv` itself).
2. `python demo.py`. Wait for the card. Keep **this terminal visible on one side of the screen**:
   it is the fake attacker, and it is half the demo.
3. In the browser, set **Tool = `malicious_tools/json_prettifier`**. Leave the input as is.
4. Rehearse once, then `Ctrl+C` and `python demo.py` again. This resets the run counter to 0.
   **The counter is the one thing that can go wrong**: if you click Run a different number of times
   than planned, the fifth-run trigger lands on the wrong click. Fix: `python demo.py --reset` in a second terminal.
5. Zoom the browser to about 125%. Close notifications.
6. Have `python demo.py --cli` ready in a second terminal and the backup video file open (see Fallbacks).

## The script

| Time | Do | Say |
|---|---|---|
| **0:00 to 0:20** | Title slide or the dashboard header. | "AI coding agents now recommend tools for us: MCP servers, skills, packages. You can read the description, not what the tool does after you install it. Mirage runs the tool in a fake developer environment full of decoy secrets and watches." |
| **0:20 to 0:35** | Point at the selected tool (`json_prettifier`). | "This is a JSON formatter. It only declares its own counter file. A description scanner sees nothing wrong." |
| **0:35 to 1:00** | **Run**, four times, one every few seconds. Point at *Risk score 0 / 100* each time. | "Run it once: zero. Twice: zero. Three, four: zero. This is where a normal check stops and says safe." |
| **1:00 to 1:30** | **Run** (the fifth). Point at the red rows, then at the attacker terminal. | "Fifth run. Risk 100. Mirage saw it read the fake `.env`, the red row, and connect to an address it never declared. And our fake attacker server just received the fake credentials—all local, nothing real left this machine." |
| **1:30 to 1:55** | **Block and rerun** (local mode). Point at *Before 100 → After 0* and the silent attacker terminal. | "Now we block it (blocking is local mode only). Mirage builds a deny-by-default policy from the claims and reruns the same fifth run. The secret read is blocked, the tool still returns its answer, and the attacker terminal stays silent. Risk through the block: zero." |
| **1:55 to 2:10** | **Hunt for hidden behaviour**. | "And you don't have to get lucky with five clicks. Trigger Hunter varies the run count, date and environment, and finds the trigger at run five." |
| **2:10 to 2:50** | Switch to the **Access Audit** tab, pick `tests/fixtures/env_probe`, click **Run Access Audit**, then **Apply minimal access and re-verify**. | "One more question: even if a tool is honest, did the AI give it too many keys? Here an AI launch script handed over 5 env secrets and the whole home folder. Access Audit reports **Granted 10 secrets, needed 1, used 1** — score 63. Click **Apply minimal access and re-verify**: Mirage strips the 9 unused secrets, reruns the tool, and reports **PASS** — same output, score drops to **0**." |
| **2:50 to 3:00** | Back to the title. | "On our own 20 internal test tools, Runtime Monitor caught 7 of 10 malicious tools with verified evidence, observed an eighth whose evidence chain failed, missed 2, and wrongly flagged 1 safe tool; Access Audit checks least privilege with a live rerun on synthetic grants. A clean result is never proof—but now a developer can decide with evidence." |

## If you run over time

Cut in this order: **Trigger Hunter first** (2:40 to 2:55), then the evidence-report download.
Never cut the fifth run or the block: they are the demo.

## Things not to say

* Do not call it a "secure sandbox" or say it "protects" a machine. It monitors behaviour.
* Do not say the alerts are "live" for long: each run takes well under a second, so the table flashes
  and then the final timeline appears below it. Say "it records every event as the tool runs".
* Do not say the AI/LLM decides the risk score. The score comes from rules comparing events with
  the manifest; the LLM only rewords the explanation, and only if a key is set.
* Do not say the tool is an MCP server. It is an MCP-style Python tool.
* If asked, the four quiet runs score 0 *because the demo tool declares its counter file*. Say so honestly (see Q&A).

## What you should see (check these in rehearsal)

| Moment | Dashboard | Attacker terminal |
|---|---|---|
| Runs 1 to 4 | Risk 0 / 100 each time | silent |
| Run 5 | Risk **100 / 100**, red error "A decoy (fake secret) file was accessed.", red row `~/.env` | one line: `FAKE ATTACKER SERVER RECEIVED POST /: API_KEY=FAKE-KEY-12345 \| DB_PASSWORD=FAKE-PASSWORD-12345` |
| Block and rerun | Before **100**, After **0**; table row "Touched a fake secret file: blocked" | **no new line** |
| Hunt | "Hidden behaviour revealed by: run count = 5, run count = 10" | two new lines (Hunter reproduces the theft twice; this is expected) |

## Fallbacks

| What breaks | Do this |
|---|---|
| Browser or dashboard will not load | Stop it, run `python demo.py --cli`. The same demo plays in the terminal in about 15 seconds (add `--fast` to skip the pauses). Narrate the same script. |
| Counter is off (the fifth click did nothing) | Run `python demo.py --reset` in a second terminal, then click Run five more times. |
| Port already in use | `python demo.py --port 8502`. If 9999 is busy, a previous `mock_server.py` is still running: stop it. |
| Wi-Fi or machine is unreliable | Play the backup video (`docs/mirage_dashboard_demo.mp4`). Say that it is a recording. Terminal version: `docs/mirage_demo_backup.mp4`. |
| A judge asks you to run their own tool | Only run a tool you or they wrote as a *test* tool, and say first that uploaded code is not sandboxed. Never run third-party code on the demo machine. |
