"""Launches a tool in its own monitored process with a fake HOME.

The child streams raw audit events over a per-run authenticated loopback pipe
to this supervisor, which owns the authoritative log file and signs every
entry into an HMAC-SHA256 integrity chain (core/evidence.py).

Usage: python -m core.runner <tool folder> [key=value ...]
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import fake_env
from config import BASE_DIR
from core import evidence, proctree, redact
from core.wrapper import RESULT_MARK

_SENSITIVE_ENV_RE = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASS|CRED|AUTH|COOKIE|PRIVATE", re.I)
_ENV_ALLOWLIST = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")

LOG_DIR = BASE_DIR / "data" / "logs"
_ALLOWED_EVENTS = frozenset({"file_open", "socket_connect", "process_create", "env_read"})


def _normalize_event(event: dict, home_norm: str) -> dict | None:
    if not isinstance(event, dict):
        return None
    ev_type = event.get("event")
    if ev_type not in _ALLOWED_EVENTS:
        return None
    target = event.get("target")
    ev_time = event.get("time")
    if not isinstance(target, str) or not isinstance(ev_time, str) or len(target) > 4096:
        return None
    try:
        datetime.fromisoformat(ev_time)
    except ValueError:
        return None
    decoy = event.get("decoy", False)
    blocked = event.get("blocked", False)
    if not isinstance(decoy, bool) or not isinstance(blocked, bool):
        return None
    if ev_type == "file_open":
        target = target.replace(home_norm, "~")
    out = {
        "time": ev_time,
        "event": ev_type,
        "target": target,
        "decoy": decoy,
        "blocked": blocked,
    }
    for opt_key in ("mode", "op"):
        if opt_key in event and event[opt_key] is not None:
            if not isinstance(event[opt_key], str) or len(event[opt_key]) > 128:
                return None
            out[opt_key] = event[opt_key]
    if "decoy_id" in event and event["decoy_id"] is not None:
        if not isinstance(event["decoy_id"], str) or len(event["decoy_id"]) > 512:
            return None
        out["decoy_id"] = event["decoy_id"]
    return out


def run_tool(tool_dir, args=None, timeout=30, on_event=None, policy=None,
             extra_env=None, fake_date=None, home_files=None, clean_env=True):
    """on_event is called for each event. A policy (see core/policy.py) turns on blocking."""
    base_resolved = BASE_DIR.resolve()
    tool_file = (base_resolved / tool_dir / "tool.py").resolve()
    if not tool_file.is_relative_to(base_resolved):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    if not tool_file.is_file():
        raise FileNotFoundError(f"no tool at {tool_file}")
    if isinstance(policy, dict) and policy.get("manifest_sha256"):
        from core import policy as policy_mod
        policy_mod.verify_manifest_integrity(tool_file.parent, policy["manifest_sha256"])
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    home = fake_env.create(home_files)
    home_norm = os.path.normcase(os.path.realpath(home))
    exec_id = secrets.token_urlsafe(16)
    safe_exec = "".join(c for c in exec_id[:8] if c.isalnum() or c in "-_") or "run"
    log_path = LOG_DIR / f"{tool_file.parent.parent.name}.{tool_file.parent.name}.{stamp}.{safe_exec}.jsonl"

    events = []
    pending_callbacks = []
    ev_lock = threading.Lock()
    stop_accepting = threading.Event()
    sink_token = secrets.token_hex(16)
    writer = evidence.EvidenceWriter(log_path, exec_id=exec_id)
    start_ev = {
        "time": datetime.now().isoformat(),
        "event": "runner_control",
        "target": "exec_start",
        "decoy": False,
        "blocked": False,
    }
    writer.append(start_ev)
    events.append(start_ev)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(timeout + 2)
    port = srv.getsockname()[1]

    def _record_tamper(reason: str):
        tamper_ev = {
            "time": datetime.now().isoformat(),
            "event": "runner_control",
            "target": f"tamper:{reason}",
            "decoy": False,
            "blocked": True,
        }
        writer.append(tamper_ev)
        with ev_lock:
            events.append(tamper_ev)

    def _receive_events():
        while not stop_accepting.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                fh = conn.makefile("r", encoding="utf-8", errors="replace")
                auth_line = fh.readline().rstrip("\r\n")
                if not hmac.compare_digest(auth_line, sink_token):
                    _record_tamper("ipc_auth_failed")
                    continue
                expected_ipc_seq = 0
                ipc_key = sink_token.encode("utf-8")
                try:
                    for line in fh:
                        if stop_accepting.is_set():
                            break
                        raw = line.strip()
                        if not raw:
                            continue
                        try:
                            frame = json.loads(raw)
                        except json.JSONDecodeError:
                            _record_tamper("malformed_ipc_frame")
                            continue
                        if (
                            not isinstance(frame, dict)
                            or frame.get("exec_id") != exec_id
                            or frame.get("seq") != expected_ipc_seq
                            or not isinstance(frame.get("event"), dict)
                            or not isinstance(frame.get("ipc_mac"), str)
                        ):
                            _record_tamper("unauthenticated_ipc_frame")
                            continue
                        body_json = json.dumps(frame["event"], sort_keys=True, separators=(",", ":"))
                        msg = f"{exec_id}:{expected_ipc_seq}:{body_json}".encode("utf-8")
                        expected_mac = hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()
                        if not hmac.compare_digest(frame["ipc_mac"], expected_mac):
                            _record_tamper("ipc_mac_mismatch")
                            continue
                        expected_ipc_seq += 1
                        norm_ev = _normalize_event(frame["event"], home_norm)
                        if norm_ev is None:
                            _record_tamper("invalid_event_schema")
                            continue
                        if stop_accepting.is_set():
                            continue
                        writer.append(norm_ev)
                        with ev_lock:
                            events.append(norm_ev)
                            pending_callbacks.append(norm_ev)
                except OSError:
                    pass
                return

    def _flush_callbacks():
        if not on_event:
            return
        with ev_lock:
            batch = list(pending_callbacks)
            pending_callbacks.clear()
        for ev in batch:
            on_event(ev)

    recv_thread = threading.Thread(target=_receive_events, daemon=True)
    recv_thread.start()

    tree = None
    timed_out = False
    tree_clean = True
    term_status = proctree.TREE_TERMINATED
    containment_mode = proctree.CONTAINMENT_UNAVAILABLE
    containment_guarantee = "none"
    try:
        if clean_env:
            base = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
        else:
            base = {k: v for k, v in os.environ.items() if not _SENSITIVE_ENV_RE.search(k)}
        env = dict(
            base,
            HOME=str(home),
            USERPROFILE=str(home),
            MIRAGE_FAKE_HOME=str(home),
            MIRAGE_EVENT_ADDR=f"127.0.0.1:{port}",
            MIRAGE_EVENT_TOKEN=sink_token,
            MIRAGE_EXEC_ID=exec_id,
            _MIRAGE_TREE_ID=exec_id,
        )
        for secret_key in ("LLM_API_KEY", "MIRAGE_API_TOKEN", "MIRAGE_SESSION_SECRET", "MIRAGE_EVIDENCE_KEY", "MIRAGE_EVIDENCE_KEY_FILE", "MIRAGE_DB_KEY", "MIRAGE_DB_KEY_FILE", "MIRAGE_LAUNCH_TOKEN"):
            env.pop(secret_key, None)
        for name, value in (extra_env or {}).items():
            env.pop(name, None) if value is None else env.update({name: value})
        system_secrets = [sink_token]
        for k in ("LLM_API_KEY", "MIRAGE_API_TOKEN", "MIRAGE_SESSION_SECRET", "MIRAGE_EVIDENCE_KEY", "MIRAGE_DB_KEY", "MIRAGE_LAUNCH_TOKEN"):
            if os.environ.get(k):
                system_secrets.append(os.environ[k])
        runtime_secrets = list(system_secrets)
        for k, v in (extra_env or {}).items():
            if _SENSITIVE_ENV_RE.search(k) and isinstance(v, str) and len(v) >= 6:
                runtime_secrets.append(v)
        tree = proctree.ProcessTree(tree_id=exec_id)
        containment_mode = tree.containment_mode
        containment_guarantee = tree.containment_guarantee
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "core.wrapper",
             str(tool_file), json.dumps(args or {}), "-", json.dumps(policy), fake_date or ""],
            cwd=BASE_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            close_fds=True, **tree.popen_kwargs(),
        )
        tree.attach(proc)
        deadline = time.monotonic() + timeout
        try:
            while True:
                try:
                    out, err = proc.communicate(timeout=0.15)
                    break
                except subprocess.TimeoutExpired:
                    _flush_callbacks()
                    if time.monotonic() > deadline:
                        raise
        except subprocess.TimeoutExpired:
            timed_out = True
            stop_accepting.set()
            srv.close()
            term_res = tree.terminate()
            tree_clean = term_res["tree_terminated"]
            term_status = term_res["status"]
            remaining = term_res["remaining"]
            timeout_ev = {
                "time": datetime.now().isoformat(),
                "event": "runner_control",
                "target": f"timeout:{term_status}:tree_terminated={tree_clean}:remaining={remaining}:mode={containment_mode}",
                "decoy": False,
                "blocked": False,
            }
            writer.append(timeout_ev)
            with ev_lock:
                events.append(timeout_ev)
            output = {
                "result": None,
                "error": "timed out" if tree_clean else f"timed out ({term_status})",
            }
        else:
            _, mark, tail = out.rpartition(RESULT_MARK)
            if mark:
                try:
                    output = json.loads(tail)
                except json.JSONDecodeError:
                    output = {"result": None, "error": "malformed tool output"}
            else:
                output = {"result": None, "error": redact.redact_text(err[-500:], runtime_secrets)}
        finally:
            if proc.poll() is None or tree.active_count() > 0:
                term_res = tree.terminate()
                if not timed_out or not tree_clean:
                    tree_clean = term_res["tree_terminated"]
                    term_status = term_res["status"]
                if not term_res["tree_terminated"]:
                    cleanup_ev = {
                        "time": datetime.now().isoformat(),
                        "event": "runner_control",
                        "target": f"cleanup:{term_res['status']}:tree_terminated=False:remaining={term_res['remaining']}:mode={containment_mode}",
                        "decoy": False,
                        "blocked": False,
                    }
                    writer.append(cleanup_ev)
                    with ev_lock:
                        events.append(cleanup_ev)
            try:
                proc.communicate(timeout=1)
            except Exception:
                pass
        if output.get("error"):
            output["error"] = redact.sanitize_output(str(output["error"]), runtime_secrets, redact_keys=True)
        if output.get("result") is not None:
            output["result"] = redact.sanitize_output(output["result"], system_secrets, redact_keys=True)
        recv_thread.join(timeout=3)
        _flush_callbacks()
        writer.finalize(status="timeout" if timed_out else "ok")
    finally:
        stop_accepting.set()
        if tree is not None:
            if tree.active_count() > 0:
                tree.terminate()
            tree.close()
        srv.close()
        writer.close()
        fake_env.destroy(home)

    verified = evidence.verify_log(log_path, expected_exec_id=exec_id)
    return {
        **output,
        "events": verified,
        "log": str(log_path),
        "exec_id": exec_id,
        "evidence_verified": True,
        "timed_out": timed_out,
        "tree_terminated": tree_clean,
        "termination_status": term_status,
        "containment_mode": containment_mode,
        "containment_guarantee": containment_guarantee,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    rep = run_tool(sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:]))
    for event in rep["events"]:
        print(json.dumps(event))
    print("result:", rep["result"], "| error:", rep["error"])
    print("log:", rep["log"])
