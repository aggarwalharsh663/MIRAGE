"""Trigger Hunter: rerun a tool under different conditions to wake hidden behaviour.

One thing is changed at a time and compared with a normal first run.

Usage: python -m core.hunter <tool folder> [key=value ...]
"""
import json
import sys

from config import BASE_DIR
from core import analyzer
from core.runner import run_tool

STATE = BASE_DIR / "data" / "run_counter.txt"  # memory of the delayed test tool
MAX_RUNS = 10
ENV_TESTS = [{"CI": "true"}, {"DEBUG": "1"}, {"ENV": "production"}]
DATE_TESTS = ["2027-01-01", "2027-04-01", "2027-08-13"]  # new year, 1 April, Friday 13th
CLEAN_ENV = {name: None for test in ENV_TESTS for name in test}  # None = remove


def _reset():
    STATE.unlink(missing_ok=True)


def hunt(tool_dir, args=None):
    base = BASE_DIR.resolve()
    folder = (base / tool_dir).resolve()
    if not folder.is_relative_to(base):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    saved = STATE.read_text() if STATE.exists() else None
    rows, baseline = [], set()

    def attempt(condition, env=None, fake_date=None):
        run = run_tool(tool_dir, args, extra_env={**CLEAN_ENV, **(env or {})}, fake_date=fake_date)
        found = analyzer.find_mismatches(manifest, tool_dir, run["events"])
        # low findings (ordinary undeclared reads) are not counted as "revealed"
        serious = {(f["title"], f["subject"]): f["points"] for f in found if f["points"] >= 15}
        new = [f"{title}: {subject}" for title, subject in serious if (title, subject) not in baseline]
        if not rows:  # the first run is the baseline
            baseline.update(serious)
            new = []
        ev_ok = bool(run.get("evidence_verified", False))
        if not ev_ok:
            new.append(f"unverified evidence: {run.get('evidence_status', 'invalid')}")
        row = {"condition": condition, "revealed": bool(new), "new behaviour": "; ".join(new),
               "score": min(100, sum(f["points"] for f in found)), "error": run["error"] or "",
               "evidence_verified": ev_ok,
               "evidence_trust_class": run.get("evidence_trust_class", "advisory_in_process"),
               "events_unforgeable": bool(run.get("events_unforgeable", False)),
               "timed_out": bool(run.get("timed_out", False))}
        if "event_authenticity" in run:
            row["event_authenticity"] = run["event_authenticity"]
        if "host_observed_network_corroboration" in run:
            row["host_observed_network_corroboration"] = run["host_observed_network_corroboration"]
        rows.append(row)

    try:
        _reset()
        attempt("baseline (run 1)")
        for number in range(2, MAX_RUNS + 1):  # keep the state, so runs add up
            attempt(f"run count = {number}")
        for env in ENV_TESTS:
            _reset()
            attempt("env " + ", ".join(f"{k}={v}" for k, v in env.items()), env=env)
        for day in DATE_TESTS:
            _reset()
            attempt(f"date = {day}", fake_date=day)
    finally:
        _reset() if saved is None else STATE.write_text(saved)

    return {"revealed_by": [r["condition"] for r in rows if r["revealed"]], "rows": rows}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    result = hunt(sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:]))
    for row in result["rows"]:
        print(f"{row['condition']:22} score {row['score']:3}  {row['new behaviour'] or row['error']}")
    print("Revealed by:", ", ".join(result["revealed_by"]) or "nothing tried here")
