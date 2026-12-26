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
    _bound_policy_check = policy.check
    allow = (lambda event, _chk=_bound_policy_check, _r=rules: _chk(event, _r) is None) if rules else None
    # The runner lists fake env var names in MIRAGE_DECOY_ENV; remove it so the tool never sees it.
    decoy_env = [n for n in os.environ.pop("MIRAGE_DECOY_ENV", "").split(",") if n]
    # Read IPC bootstrap from stdin pipe first so sink_token never enters /proc/self/environ.
    sink_addr = ""
    sink_tok = ""
    exec_id = ""
    secrets_root = None
    protected_paths = ()
    try:
        if not sys.stdin.isatty():
            boot_line = sys.stdin.readline()
            if boot_line:
                boot = json.loads(boot_line)
                if isinstance(boot, dict):
                    sink_addr = str(boot.get("sink_addr", ""))
                    sink_tok = str(boot.get("sink_token", ""))
                    exec_id = str(boot.get("exec_id", ""))
                    secrets_root = boot.get("secrets_root")
                    protected_paths = tuple(boot.get("protected_paths") or ())
    except Exception:
        pass
    if not sink_addr:
        sink_addr = os.environ.pop("MIRAGE_EVENT_ADDR", "")
    if not sink_tok:
        sink_tok = os.environ.pop("MIRAGE_EVENT_TOKEN", "")
    if not exec_id:
        exec_id = os.environ.pop("MIRAGE_EXEC_ID", "")
    # Detach child stdin to DEVNULL immediately after reading bootstrap so tool.py cannot read supervisor stdin.
    try:
        devnull_fd = os.open(os.devnull, os.O_RDONLY)
        try:
            os.dup2(devnull_fd, 0)
        finally:
            if devnull_fd != 0:
                os.close(devnull_fd)
        sys.stdin = open(0, "r", encoding="utf-8", closefd=False)
    except OSError:
        pass
    event_sink = None
    if sink_addr and sink_tok:
        host, _, port = sink_addr.rpartition(":")
        event_sink = (host, int(port), sink_tok, exec_id)
    mon_handle = monitor.install(
        log_path,
        [FAKE_HOME / name for name in fake_env.FILES],
        allow,
        decoy_env,
        event_sink=event_sink,
        secrets_root=secrets_root,
        protected_paths=protected_paths,
    )
    sink_tok = ""
    sink_addr = ""
    secrets_root = None
    protected_paths = ()
    try:
        import io
        orig_stdout = sys.stdout
        sys.stdout = io.StringIO()
        try:
            tool = runpy.run_path(tool_file)
            output = {"result": tool["run"](json.loads(args_json))["result"], "error": None}
        finally:
            sys.stdout = orig_stdout
    except Exception as exc:
        output = {"result": None, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if mon_handle is not None and hasattr(mon_handle, "finalize"):
            mon_handle.finalize()
    print("\n" + RESULT_MARK + json.dumps(output))


if __name__ == "__main__":
    main()
