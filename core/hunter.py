"""Trigger Hunter: rerun a tool under different conditions to wake hidden behaviour.

One thing is changed at a time and compared with a normal first run.

Usage: python -m core.hunter <tool folder> [key=value ...]
"""
import json
import sys

from config import BASE_DIR
from core import analyzer, policy
from core.runner import run_tool

STATE = BASE_DIR / "data" / "run_counter.txt"  # memory of the delayed test tool
MAX_RUNS = 10
ENV_TESTS = [{"CI": "true"}, {"DEBUG": "1"}, {"APP_ENV": "production"}]
DATE_TESTS = ["2027-01-01", "2027-04-01", "2027-08-13"]  # new year, 1 April, Friday 13th
CLEAN_ENV = {name: None for test in ENV_TESTS for name in test}  # None = remove


def _reset():
    # Never follow a planted symlink at the counter path.
    STATE.unlink(missing_ok=True)


def _read_state():
    if STATE.is_symlink() or not STATE.exists():
        return None
    return STATE.read_text()


def _write_state(text):
    STATE.unlink(missing_ok=True)  # drop any symlink instead of following it
    STATE.write_text(text)


def hunt(tool_dir, args=None, untrusted=None, allow_local=False):
    base = BASE_DIR.resolve()
    # Lexical path first: resolving before the symlink check would
    # erase the evidence and let a bundled-looking folder whose
    # tool.py/manifest.json links elsewhere confer bundled trust.
    from pathlib import Path
    _raw = Path(str(tool_dir))
    lexical = _raw if _raw.is_absolute() else BASE_DIR / _raw
    for _candidate in (lexical, lexical / "tool.py", lexical / "manifest.json"):
        if policy.symlink_component_below_base(_candidate) is not None:
            raise ValueError(f"tool path must not contain a symlink: {tool_dir}")
    folder = lexical.resolve()
    if not folder.is_relative_to(base):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    if (folder / "manifest.json").is_symlink():
        raise ValueError("manifest.json must not be a symlink")
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    saved = _read_state()
    rows, baseline = [], set()

    def attempt(condition, env=None, fake_date=None):
        run = run_tool(tool_dir, args, extra_env={**CLEAN_ENV, **(env or {})}, fake_date=fake_date, untrusted=untrusted, allow_local=allow_local)
        found = analyzer.find_mismatches(manifest, tool_dir, run["events"])
        # low findings (ordinary undeclared reads) are not counted as "revealed"
        serious = {(f["title"], f["subject"]): f["points"] for f in found if f["points"] >= 15}
        new = [f"{title}: {subject}" for title, subject in serious if (title, subject) not in baseline]
        if not rows:  # the first run is the baseline
            baseline.update(serious)
            new = []
        from core import evidence_model
        projected = evidence_model.project_trust_fields(run)
        ev_ok = projected["evidence_verified"]
        if not ev_ok:
            new.append(f"unverified evidence: {run.get('evidence_status', 'invalid')}")
        row = {"condition": condition, "revealed": bool(new), "new behaviour": "; ".join(new),
               "score": min(100, sum(f["points"] for f in found)),
               "score_is_lower_bound": not ev_ok, "error": run["error"] or "",
               "timed_out": bool(run.get("timed_out", False)),
               **projected}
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
        _reset() if saved is None else _write_state(saved)

    return {"revealed_by": [r["condition"] for r in rows if r["revealed"]], "rows": rows}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    result = hunt(sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:]))
    for row in result["rows"]:
        print(f"{row['condition']:22} score {row['score']:3}  {row['new behaviour'] or row['error']}")
    print("Revealed by:", ", ".join(result["revealed_by"]) or "nothing tried here")
