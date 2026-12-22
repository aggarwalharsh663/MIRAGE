"""Runs inside the child process: install the monitor, then run the tool."""
import json
import os
import runpy
import sys

from pathlib import Path
import fake_env
from config import FAKE_HOME
from core import counter, fake_clock, monitor, policy

RESULT_MARK = "@@MIRAGE_RESULT@@"


def main():
    tool_file, args_json, log_path, policy_json, fake_date = sys.argv[1:6]
    if fake_date:
        fake_clock.set_date(fake_date)
    rules = json.loads(policy_json)  # null means only watch
    if isinstance(rules, dict) and rules.get("manifest_sha256"):
        policy.verify_manifest_integrity(Path(tool_file).resolve().parent, rules["manifest_sha256"])
    allow = (lambda event: policy.check(event, rules) is None) if rules else None
    # The runner lists fake env var names in MIRAGE_DECOY_ENV; remove it so the tool never sees it.
    decoy_env = [n for n in os.environ.pop("MIRAGE_DECOY_ENV", "").split(",") if n]
    sink_addr = os.environ.pop("MIRAGE_EVENT_ADDR", "")
    sink_tok = os.environ.pop("MIRAGE_EVENT_TOKEN", "")
    exec_id = os.environ.pop("MIRAGE_EXEC_ID", "")
    event_sink = None
    if sink_addr and sink_tok:
        host, _, port = sink_addr.rpartition(":")
        event_sink = (host, int(port), sink_tok, exec_id)
    monitor.install(log_path, [FAKE_HOME / name for name in fake_env.FILES], allow, decoy_env, event_sink=event_sink)
    try:
        tool = runpy.run_path(tool_file)
        output = {"result": tool["run"](json.loads(args_json))["result"], "error": None}
    except Exception as exc:
        output = {"result": None, "error": f"{type(exc).__name__}: {exc}"}
    print("\n" + RESULT_MARK + json.dumps(output))


if __name__ == "__main__":
    main()
