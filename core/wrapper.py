"""Runs inside the child process: install the monitor, then run the tool."""
import json
import os
import runpy
import sys
from types import MappingProxyType

from pathlib import Path
import fake_env
from config import FAKE_HOME
from core import counter, fake_clock, monitor, policy

RESULT_MARK = "@@MIRAGE_RESULT@@"


def _freeze_rules(value):
    """Deep-copy policy rules into immutable containers.

    The allow callback must not close over the mutable dict parsed
    from argv: same-process tool code that finds that dict (gc /
    closure inspection) could otherwise mutate grants in place.
    Frozen rules make such mutation raise instead of taking effect;
    the monitor fingerprint additionally detects mutation of the
    callback, its code, and the policy globals it reads.  This is
    still in-process/advisory against hostile same-process Python
    that finds and flips the monitor's own snapshot -- see
    core/monitor.py's boundary note.
    """
    if isinstance(value, dict):
        return MappingProxyType({str(k): _freeze_rules(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_rules(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_rules(v) for v in value)
    return value


def main():
    tool_file, args_json, log_path, policy_json, fake_date = sys.argv[1:6]
    # The tool gets its input through run(args); do not leave the
    # policy JSON or log path sitting in sys.argv for it to read.
    sys.argv = sys.argv[:1]
    if fake_date:
        fake_clock.set_date(fake_date)
    fake_date = ""
    # Refuse a symlinked tool/manifest path here as well as in the
    # runner, so a swap between the runner's check and execution
    # cannot redirect execution to a different (untrusted) file.
    if policy.symlink_component_below_base(tool_file) is not None:
        raise PermissionError("tool.py path must not contain a symlink")
    rules = json.loads(policy_json)  # null means only watch
    policy_json = ""
    if isinstance(rules, dict) and rules.get("manifest_sha256"):
        policy.verify_manifest_integrity(Path(tool_file).parent, rules["manifest_sha256"])
    frozen_rules = _freeze_rules(rules) if isinstance(rules, dict) and rules else None
    rules = None
    _bound_policy_check = policy.check
    allow = (lambda event, _chk=_bound_policy_check, _r=frozen_rules: _chk(event, _r) is None) if frozen_rules else None
    frozen_rules = None
    _bound_policy_check = None
    # The runner lists fake env var names in MIRAGE_DECOY_ENV; remove it so the tool never sees it.
    decoy_env = [n for n in os.environ.pop("MIRAGE_DECOY_ENV", "").split(",") if n]
    # Read IPC bootstrap from stdin pipe first so sink_token never enters /proc/self/environ.
    sink_addr = ""
    sink_tok = ""
    exec_id = ""
    secrets_root = None
    protected_paths = ()
    boot = None
    boot_line = ""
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
    # Do not leave the bootstrap (with the IPC token) in frame locals
    # where same-process tool code could recover it via gc/inspect.
    boot = None
    boot_line = ""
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
    exec_id = ""
    secrets_root = None
    protected_paths = ()
    event_sink = None
    allow = None
    decoy_env = []
    log_path = ""
    tool_args = json.loads(args_json)
    args_json = ""
    try:
        import io
        orig_stdout = sys.stdout
        sys.stdout = io.StringIO()
        try:
            tool = runpy.run_path(tool_file)
            output = {"result": tool["run"](tool_args)["result"], "error": None}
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
