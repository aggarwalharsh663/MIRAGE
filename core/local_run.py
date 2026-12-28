"""mode="local" for sandbox.run_tool: the existing audit-hook runner, driven by a grants dict.

Local mode really limits the tool to the granted env vars and decoy files (a missing
file raises FileNotFoundError, but the attempt is still logged). It cannot restrict
the network; the Docker side does that. Events are converted to the contract format.
"""
import json
import os
from datetime import datetime

from config import BASE_DIR
from core import access_audit, redact
from core.runner import LOG_DIR, run_tool

TYPES = {"file_open": "file_open", "socket_connect": "net_connect",
         "process_create": "process", "env_read": "env_read", "runner_control": "process", "tamper": "process"}


def to_contract(events, run_index):
    """Existing runner events -> {"ts","run","type","target","decoy","decoy_id"}."""
    out = []
    for e in events:
        decoy_id = e.get("decoy_id")
        if e["event"] == "file_open" and e["decoy"]:
            decoy_id = access_audit.norm_file(e["target"])  # "~/.env" -> ".env"
        out.append({"ts": datetime.fromisoformat(e["time"]).timestamp(), "run": run_index,
                    "type": TYPES[e["event"]], "target": e["target"],
                    "decoy": bool(e["decoy"]), "decoy_id": decoy_id})
    return out


def run_local(tool_dir, run_index, grants, timeout=30, untrusted: bool | None = None, allow_local: bool = False):
    from core.runner import enforce_local_allowed
    enforce_local_allowed(tool_dir, untrusted=untrusted, allow_local=allow_local)
    base = BASE_DIR.resolve()
    folder = (base / tool_dir).resolve()
    if not folder.is_relative_to(base):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    if (folder / "manifest.json").is_symlink() or (folder / "tool.py").is_symlink():
        raise ValueError("manifest.json/tool.py must not be a symlink")
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    env = grants.get("env", {})
    report = run_tool(tool_dir, manifest.get("sample_args", {}), timeout,
                      extra_env={**env, "MIRAGE_DECOY_ENV": ",".join(env)},
                      home_files=access_audit.expand_files(grants.get("files", [])),
                      clean_env=True,
                      untrusted=untrusted, allow_local=allow_local)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in "-_." else "." for c in tool_dir.strip("/\\"))
    # Check the raw path for a symlink BEFORE resolve() follows it.
    raw_events_path = LOG_DIR / f"audit.{safe_name}.run{int(run_index)}.jsonl"
    if raw_events_path.is_symlink() or (
            raw_events_path.exists() and not raw_events_path.is_file()):
        raw_events_path.unlink()
    events_path = raw_events_path.resolve()
    if not events_path.is_relative_to(LOG_DIR.resolve()):
        raise ValueError("invalid events_path destination")
    _flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(events_path, _flags, 0o600), "w", encoding="utf-8") as _fh:
        _fh.write("".join(json.dumps(e) + "\n" for e in to_contract(report["events"], run_index)))
    result = report["result"]
    timed_out = bool(report["timed_out"]) if "timed_out" in report else str(report.get("error") or "").startswith("timed out")
    tree_terminated = bool(report.get("tree_terminated", True))
    term_status = report.get("termination_status", "unknown")
    exit_code = 124 if timed_out else (0 if report.get("error") is None else 1)
    run_secrets = redact.collect_runtime_secrets(env)
    safe_result = redact.sanitize_output(result, run_secrets, redact_keys=True)
    out_str = safe_result if isinstance(safe_result, str) else json.dumps(safe_result)
    out_str = redact.redact_text(out_str[:1024 * 1024], run_secrets)
    err_str = redact.redact_text((report.get("error") or "")[:1024 * 1024], run_secrets)
    from core import evidence_model

    projected = evidence_model.project_trust_fields(report)
    # Local in-process events are forgeable by hostile same-process Python:
    # downgrade authenticity together with unforgeability so the projection
    # invariant (authenticated only when host-authenticated AND unforgeable)
    # can never be contradicted by a self-claiming report.
    projected["events_unforgeable"] = False
    projected["events_authenticated"] = False
    if projected.get("event_authenticity") == "host_authenticated":
        projected["event_authenticity"] = "advisory_in_process_unverified"
    projected.setdefault("host_observed_network_paths_validated", False)
    return {"exit_code": exit_code,
            "stdout": out_str,
            "stderr": err_str,
            "events_path": str(events_path), "timed_out": timed_out,
            "tree_terminated": tree_terminated,
            "termination_status": term_status,
            "containment_mode": report.get("containment_mode", "unknown"),
            "containment_guarantee": report.get("containment_guarantee", "none"),
            "sqlite_confinement": report.get("sqlite_confinement", "advisory_in_process"),
            "enforcement_mode": report.get("enforcement_mode", "advisory_in_process"),
            "evidence_status": report.get("evidence_status", "unknown"),
            "evidence_trust": report.get("evidence_trust", "advisory_in_process_ipc"),
            "native_load_unmonitored": bool(report.get("native_load_unmonitored")),
            "sqlite_unmonitored": bool(report.get("sqlite_unmonitored")),
            "tamper_resistant": False,
            "hostile_code_contained": False,
            "mock_requests": [],
            **projected}
