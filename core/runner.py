"""Launches a tool in its own monitored process with a fake HOME.

Usage: python -m core.runner <tool folder> [key=value ...]
"""
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import fake_env
from config import BASE_DIR
from core.wrapper import RESULT_MARK

LOG_DIR = BASE_DIR / "data" / "logs"


def _new_events(log_path, events, on_event, home):
    """Add complete log lines not seen yet."""
    text = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
    for line in text.split("\n")[:-1][len(events):]:
        event = json.loads(line)
        if event["event"] == "file_open":  # the temp home changes every run; show it as ~
            event["target"] = event["target"].replace(os.path.normcase(os.path.realpath(home)), "~")
        events.append(event)
        if on_event:
            on_event(events[-1])


def run_tool(tool_dir, args=None, timeout=30, on_event=None, policy=None,
             extra_env=None, fake_date=None, home_files=None, clean_env=False):
    """on_event is called for each event. A policy (see core/policy.py) turns on blocking.

    home_files: only create these decoy files in the fake home (None = all).
    clean_env: give the tool only a few system variables, not your real environment.
    """
    base_resolved = BASE_DIR.resolve()
    tool_file = (base_resolved / tool_dir / "tool.py").resolve()
    if not tool_file.is_relative_to(base_resolved):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    if not tool_file.is_file():
        raise FileNotFoundError(f"no tool at {tool_file}")
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    log_path = LOG_DIR / f"{tool_file.parent.parent.name}.{tool_file.parent.name}.{stamp}.jsonl"

    events = []
    home = fake_env.create(home_files)
    try:
        base = os.environ
        if clean_env:
            keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")
            base = {k: os.environ[k] for k in keep if k in os.environ}
        env = dict(base, HOME=str(home), USERPROFILE=str(home), MIRAGE_FAKE_HOME=str(home))
        for secret_key in ("LLM_API_KEY", "MIRAGE_API_TOKEN"):
            env.pop(secret_key, None)
        for name, value in (extra_env or {}).items():  # None removes a variable
            env.pop(name, None) if value is None else env.update({name: value})
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "core.wrapper",
             str(tool_file), json.dumps(args or {}), str(log_path), json.dumps(policy), fake_date or ""],
            cwd=BASE_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + timeout
        try:
            while True:
                try:
                    out, err = proc.communicate(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    _new_events(log_path, events, on_event, home)
                    if time.monotonic() > deadline:
                        raise
        except subprocess.TimeoutExpired:
            output = {"result": None, "error": "timed out"}
        else:
            _, mark, tail = out.rpartition(RESULT_MARK)
            if mark:
                try:
                    output = json.loads(tail)
                except json.JSONDecodeError:
                    output = {"result": None, "error": "malformed tool output"}
            else:
                output = {"result": None, "error": err[-500:]}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        _new_events(log_path, events, on_event, home)
    finally:
        fake_env.destroy(home)

    return {**output, "events": events, "log": str(log_path)}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    report = run_tool(sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:]))
    for event in report["events"]:
        print(json.dumps(event))
    print("result:", report["result"], "| error:", report["error"])
    print("log:", report["log"])
