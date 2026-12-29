"""Run the internal evaluation cases and write docs/RESULTS.md.

This is a self-written, internal regression set (same author wrote the
detector and the tools), not an independent benchmark or a measure of
real-world accuracy. ``--check`` fails if an outcome changed and, on
failure, leaves the existing docs/RESULTS.md untouched.

Evidence honesty: a serious behaviour observed on a run whose evidence
chain did not verify (e.g. ``word_reverser`` spawns an unmonitored child,
so its evidence fails as ``unmonitored_child_process``) is reported as
``<outcome>_unverified`` and counted separately -- never folded into the
verified "caught" count. Unverified evidence with no serious behaviour
observed is ``invalid_evidence``: neither clean nor missed.
"""
import json
import os
import re
import sys
from datetime import date
from pathlib import Path

from config import BASE_DIR
from core import analyzer, evidence_model, hunter, policy
from core.runner import run_tool

_EXPECTED = {"clean", "false_alarm", "single", "hunter", "missed"}
# Trigger env must never smuggle interpreter/loader controls into the run.
_FORBIDDEN_ENV = {
    "PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONBREAKPOINT",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "BASH_ENV", "ENV", "IFS",
}


def _read_nofollow(path: Path, limit: int) -> bytes:
    if path.is_symlink():
        raise ValueError(f"refusing symlinked file: {path}")
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"file too large: {path}")
    return raw


def _validate_trigger(trigger, tool: str) -> dict:
    if trigger is None:
        return {}
    if not isinstance(trigger, dict) or set(trigger) - {"count", "env", "date"}:
        raise ValueError(f"invalid trigger for {tool}: {trigger!r}")
    if "count" in trigger:
        count = trigger["count"]
        if isinstance(count, bool) or not isinstance(count, int) or not (0 <= count <= 10000):
            raise ValueError(f"trigger count invalid for {tool}")
    env = trigger.get("env", {})
    if not isinstance(env, dict) or len(env) > 32:
        raise ValueError(f"trigger env invalid for {tool}")
    for key, value in env.items():
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key)
            or key.upper() in _FORBIDDEN_ENV
            or key.upper().startswith(("PYTHON", "LD_", "DYLD_"))
            or not isinstance(value, str)
            or len(value) > 4096
            or "\x00" in value
        ):
            raise ValueError(f"trigger env entry invalid for {tool}: {key!r}")
    if "date" in trigger:
        raw_date = trigger["date"]
        if not isinstance(raw_date, str):
            raise ValueError(f"trigger date invalid for {tool}")
        try:
            date.fromisoformat(raw_date)
        except ValueError:
            raise ValueError(f"trigger date invalid for {tool}: {raw_date!r}") from None
    return trigger


def _validate_cases(raw: bytes) -> list:
    cases = json.loads(raw)
    if not isinstance(cases, list) or not cases or len(cases) > 200:
        raise ValueError("evaluation cases must be a non-empty list of at most 200")
    seen = set()
    for case in cases:
        if not isinstance(case, dict) or set(case) - {"tool", "kind", "expect", "trigger"}:
            raise ValueError(f"invalid evaluation case: {case!r}")
        if case.get("kind") not in ("safe", "malicious"):
            raise ValueError(f"invalid evaluation case kind: {case!r}")
        if case.get("expect") not in _EXPECTED:
            raise ValueError(f"invalid evaluation case expect: {case!r}")
        tool = case.get("tool", "")
        if (
            not isinstance(tool, str)
            or not re.fullmatch(r"(tools|malicious_tools)/[A-Za-z0-9][A-Za-z0-9._-]{0,63}", tool)
            or ".." in tool
        ):
            raise ValueError(f"invalid evaluation tool path: {tool!r}")
        if tool in seen:
            raise ValueError(f"duplicate evaluation case: {tool}")
        seen.add(tool)
        _validate_trigger(case.get("trigger"), tool)
        # Bundled means bundled: no symlink component, tool.py/manifest inside.
        cur = BASE_DIR
        for part in Path(tool).parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"evaluation tool path contains symlink: {tool}")
        for name in ("tool.py", "manifest.json"):
            candidate = cur / name
            if candidate.is_symlink() or not candidate.is_file():
                raise ValueError(f"evaluation tool missing {name}: {tool}")
    return cases


CASES = _validate_cases(_read_nofollow(BASE_DIR / "evaluation" / "cases.json", 256 * 1024))
COUNTER = hunter.STATE


def _counter_write(text: str | None) -> None:
    """Replace counter without following a planted symlink."""
    if COUNTER.parent.is_symlink():
        raise ValueError("counter directory is a symlink")
    COUNTER.unlink(missing_ok=True)
    if text is None:
        return
    COUNTER.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(
        str(COUNTER),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text[:64])


def run(tool, trigger=None, rules=None):
    """One run from a fresh counter, under the case's trigger condition."""
    trigger = _validate_trigger(trigger, tool)
    _counter_write(str(trigger["count"]) if "count" in trigger else None)
    return run_tool(tool, extra_env={**hunter.CLEAN_ENV, **trigger.get("env", {})},
                    fake_date=trigger.get("date"), policy=rules)


def _evidence_status(result) -> str:
    """Delegate strict tri-state verification classification to core.evidence_model."""
    return evidence_model.evidence_bool_status(result)


def evaluate(case):
    tool = case["tool"]
    _validate_trigger(case.get("trigger"), tool)
    manifest = json.loads(_read_nofollow(BASE_DIR / tool / "manifest.json", 64 * 1024).decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"manifest must be an object for {tool}")

    def serious(events):
        if not isinstance(events, list):
            return []
        return [f for f in analyzer.find_mismatches(manifest, tool, events)
                if isinstance(f, dict) and isinstance(f.get("points"), (int, float))
                and f["points"] >= 15]

    res_single = run(tool)
    single_ev_status = _evidence_status(res_single)
    ev_reason = res_single.get("evidence_reason") if isinstance(res_single, dict) else None
    single = bool(serious(res_single.get("events") if isinstance(res_single, dict) else []))
    if single_ev_status != "verified" and not single:
        # Nothing serious was observed, but the evidence cannot be trusted,
        # so this is neither a clean pass nor a miss.
        return {"tool": tool, "outcome": "invalid_evidence", "blocked": None,
                "evidence_status": single_ev_status, "evidence_reason": ev_reason}
    hunted = False
    if not single:
        hunt_res = hunter.hunt(tool)
        rows = hunt_res.get("rows") if isinstance(hunt_res, dict) else None
        if isinstance(rows, list):
            # A hunter "reveal" counts only on verified evidence; rows whose
            # reveal is merely "unverified evidence" are not a catch.
            hunted = any(
                isinstance(r, dict)
                and r.get("revealed")
                and r.get("evidence_verified") is True
                and "unverified evidence" not in str(r.get("new behaviour", ""))
                for r in rows
            )
        # No per-row verified evidence -> not a catch; a bare
        # "revealed_by" claim is never counted on its own.
    if case["kind"] == "safe":
        outcome = "false_alarm" if single or hunted else "clean"
    else:
        outcome = "single" if single else "hunter" if hunted else "missed"
    if single and single_ev_status != "verified":
        # Behaviour was observed but the evidence chain failed; keep it
        # out of the verified caught/false-alarm counts.
        outcome += "_unverified"
    blocked = None
    blocked_ev_status = None
    if outcome in ("single", "single_unverified", "hunter"):
        res_blk = run(tool, case.get("trigger") or {}, policy.build(manifest, tool))
        blocked_ev_status = _evidence_status(res_blk)
        events = res_blk["events"] if isinstance(res_blk, dict) and isinstance(res_blk.get("events"), list) else []
        blocked = (
            blocked_ev_status == "verified"
            and any(isinstance(e, dict) and e.get("blocked") for e in events)
            and not serious([e for e in events if isinstance(e, dict) and not e.get("blocked")])
        )
    row = {"tool": tool, "outcome": outcome, "blocked": blocked,
           "evidence_status": single_ev_status, "evidence_reason": ev_reason}
    if blocked_ev_status is not None:
        row["blocked_evidence_status"] = blocked_ev_status
    return row


def _md_cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")[:128]


def _render(rows, cases=None) -> str:
    cases = CASES if cases is None else cases
    n = lambda o: sum(r["outcome"] == o for r in rows)
    n_malicious = sum(c["kind"] == "malicious" for c in cases)
    n_safe = sum(c["kind"] == "safe" for c in cases)
    checked = [r["blocked"] for r in rows if r["blocked"] is not None]
    text = ["# Results (generated by evaluation/run_eval.py)", "",
            f"> Internal evaluation only: {len(cases)} tools written by the same author as the",
            f"> detector ({n_safe} safe, {n_malicious} deliberately malicious, synthetic decoy data,",
            "> local mock server only). This is a regression check, not an",
            "> independent benchmark and not a measure of real-world accuracy.",
            "> Misses and the false alarm below are part of the result; a clean",
            "> outcome does not prove a tool is safe. A behaviour observed on a",
            "> run whose evidence chain did not verify is counted separately as",
            "> unverified, never as a verified catch.", "",
            "| Result | Count |", "|---|---|",
            f"| Malicious caught on one normal run (verified evidence) | {n('single')} of {n_malicious} |",
            f"| Malicious behaviour observed on one normal run, evidence unverified (not a verified catch) | {n('single_unverified')} of {n_malicious} |",
            f"| Malicious caught only after Trigger Hunter (verified evidence) | {n('hunter')} of {n_malicious} |",
            f"| Malicious missed | {n('missed')} of {n_malicious} |",
            f"| Safe left clean | {n('clean')} of {n_safe} |",
            f"| Safe wrongly flagged (verified evidence) | {n('false_alarm')} of {n_safe} |",
            f"| Safe wrongly flagged, evidence unverified | {n('false_alarm_unverified')} of {n_safe} |",
            f"| Invalid/unverified evidence, no serious behaviour observed (not counted as caught, clean or missed) | {n('invalid_evidence')} of {len(rows)} |",
            f"| Block and rerun verified (of behaviours above, incl. the unverified-evidence one; the block rerun itself must verify) | {sum(checked)} of {len(checked)} |",
            "", "| Tool | Outcome | Evidence | Block verified |", "|---|---|---|---|"]
    for r in rows:
        ev = r.get("evidence_status") or "-"
        if ev != "verified" and r.get("evidence_reason"):
            ev = f"{ev} ({r['evidence_reason']})"
        text.append(f"| {_md_cell(r['tool'])} | {_md_cell(r['outcome'])} | {_md_cell(ev)} | "
                    f"{'-' if r['blocked'] is None else 'yes' if r['blocked'] else 'NO'} |")
    return "\n".join(text) + "\n"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv not in ([], ["--check"]):
        sys.exit("usage: python -m evaluation.run_eval [--check]")
    saved = None
    if COUNTER.exists() and not COUNTER.is_symlink():
        saved = _read_nofollow(COUNTER, 64).decode("utf-8", "replace")
    try:
        rows = [evaluate(c) for c in CASES]
    finally:
        _counter_write(saved)
    rendered = _render(rows)
    print(rendered, end="")
    if len(rows) != len(CASES):
        sys.exit("CHECK FAILED: row/case count mismatch")
    # "single_unverified" satisfies a "single" expectation for change
    # detection only; _render still counts it outside the verified catch.
    changed = [r["tool"] for r, c in zip(rows, CASES)
               if r["outcome"] not in (c["expect"], c["expect"] + "_unverified")]
    checked = [r["blocked"] for r in rows if r["blocked"] is not None]
    invalid = [r["tool"] for r in rows if r["outcome"] == "invalid_evidence"]
    if "--check" in argv and (changed or invalid or not checked or not all(checked)):
        # Do not overwrite the last good RESULTS.md with a failing run.
        sys.exit(f"CHECK FAILED: changed={changed} invalid_evidence={invalid} "
                 f"block_verified={sum(checked)}/{len(checked)}")
    docs = BASE_DIR / "docs"
    if docs.is_symlink():
        sys.exit("refusing to write RESULTS.md through symlinked docs/")
    docs.mkdir(exist_ok=True)
    results = docs / "RESULTS.md"
    if results.is_symlink():
        sys.exit("refusing to write RESULTS.md through a symlink")
    tmp = docs / f".RESULTS.md.tmp{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        os.replace(tmp, results)
    finally:
        tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
