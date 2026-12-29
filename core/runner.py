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
from core import evidence, monitor, proctree, redact
from core.wrapper import RESULT_MARK

_SENSITIVE_ENV_RE = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASS|CRED|AUTH|COOKIE|PRIVATE|OTP|TOTP|MFA|SIGNATURE|(?:^|_)SIG(?:_|$)", re.I)
_ENV_ALLOWLIST = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")

LOG_DIR = BASE_DIR / "data" / "logs"
_ALLOWED_EVENTS = frozenset({"file_open", "socket_connect", "process_create", "env_read"})
_ALLOWED_MODES = frozenset({"read", "write"})
_ALLOWED_OPS = frozenset({
    "fdopen", "tamper", "proc_environ", "dir_fd", "dns", "bind", "listen", "native_load", "spawn_failed", "sqlite3.connect",
    "os.listdir", "os.scandir", "os.rename", "os.link", "os.symlink",
    "os.remove", "os.unlink", "os.rmdir", "os.mkdir",
    "os.chmod", "os.chown", "os.lchmod", "os.lchown", "os.truncate", "os.stat", "os.lstat", "os.readlink",
})
MAX_IPC_FRAME_BYTES = 64 * 1024
MAX_IPC_AUTH_BYTES = 256
MAX_IPC_AUTH_TIMEOUT_SEC = 2.0
MAX_UNAUTH_IPC_CONNS = 16
MAX_TAMPER_EVENTS = 5
MAX_TAMPER_CONSECUTIVE = 3
MAX_EVENTS_PER_RUN = 5000
MAX_STDIO_BYTES = 512 * 1024

STATE_INITIALIZING = "INITIALIZING"
STATE_AUTHENTICATED = "AUTHENTICATED"
STATE_COLLECTING = "COLLECTING"
STATE_FINALIZING = "FINALIZING"
STATE_VERIFIED = "VERIFIED"
STATE_FAILED = "FAILED"
STATE_INCOMPLETE = "INCOMPLETE"


def _iter_bounded_ipc_lines(
    conn: socket.socket,
    max_bytes: int,
    auth_mode: bool = False,
    deadline: float | None = None,
):
    """Incrementally read newline-delimited frames without allocating unbounded buffers.

    In auth_mode, reads 1 byte at a time so bytes belonging to subsequent event frames
    coalesced into the same TCP packet are never discarded, and enforces an overall
    monotonic `deadline` so slow-drip peers cannot reset the timeout per byte.
    """
    buf = bytearray()
    oversized = False
    recv_size = 1 if auth_mode else 4096
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # Perform one non-blocking read so already-buffered valid bytes are never discarded.
                conn.settimeout(0.0)
                try:
                    chunk = conn.recv(recv_size)
                except (BlockingIOError, socket.timeout):
                    if buf or oversized:
                        yield None, "incomplete_ipc_frame"
                    elif auth_mode:
                        yield None, "ipc_auth_timeout"
                    return
                except OSError:
                    if buf:
                        yield None, "premature_eof_partial_frame"
                    return
            else:
                conn.settimeout(remaining)
                try:
                    chunk = conn.recv(recv_size)
                except socket.timeout:
                    if buf or oversized:
                        yield None, "incomplete_ipc_frame"
                    elif auth_mode:
                        yield None, "ipc_auth_timeout"
                    return
                except OSError:
                    if buf:
                        yield None, "premature_eof_partial_frame"
                    return
        else:
            try:
                chunk = conn.recv(recv_size)
            except socket.timeout:
                if buf or oversized:
                    yield None, "incomplete_ipc_frame"
                elif auth_mode:
                    yield None, "ipc_auth_timeout"
                return
            except OSError:
                if buf:
                    yield None, "premature_eof_partial_frame"
                return
        if not chunk:
            if oversized:
                yield None, "oversized_ipc_frame"
            elif buf:
                yield None, "premature_eof_partial_frame"
            return
        for byte_idx in range(len(chunk)):
            b = chunk[byte_idx:byte_idx + 1]
            if b == b"\n":
                if oversized:
                    yield None, "oversized_ipc_frame"
                    buf.clear()
                    oversized = False
                else:
                    line = bytes(buf).decode("utf-8", errors="replace")
                    buf.clear()
                    yield line, None
                    if auth_mode:
                        return
            elif not oversized:
                if len(buf) >= max_bytes:
                    oversized = True
                    buf.clear()
                else:
                    buf.extend(b)
        if oversized and auth_mode:
            yield None, "oversized_ipc_frame"
            return


def _drain_stream_bounded(stream, max_bytes: int, sink: list[str]) -> None:
    """Read stream incrementally up to max_bytes, discarding excess to prevent memory exhaustion."""
    collected: list[str] = []
    total = 0
    truncated = False
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if total < max_bytes:
                remain = max_bytes - total
                piece = chunk[:remain]
                collected.append(piece)
                total += len(piece)
                if len(chunk) > remain:
                    truncated = True
            else:
                truncated = True
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
    text = "".join(collected)
    if truncated:
        text += "\n...[output truncated]"
    sink.append(text)


def _normalize_event(
    event: dict,
    home_norm: str,
    decoy_paths_norm: set[str] | None = None,
    decoy_env_names: set[str] | None = None,
    policy_obj: dict | None = None,
    secrets_root: str | None = None,
    protected_paths: tuple[str, ...] = (),
) -> dict | None:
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
    # Supervisor independently derives decoy & blocked outcomes; child assertions are untrusted.
    raw_target = target
    if ev_type == "file_open":
        target = raw_target.replace(home_norm, "~")
    out: dict = {
        "time": ev_time,
        "event": ev_type,
        "target": target,
        "decoy": False,
        "blocked": False,
    }
    for opt_key in ("mode", "op"):
        if opt_key in event and event[opt_key] is not None:
            val = event[opt_key]
            if not isinstance(val, str) or len(val) > 128:
                return None
            if opt_key == "mode" and val not in _ALLOWED_MODES:
                return None
            if opt_key == "op" and val not in _ALLOWED_OPS:
                return None
            out[opt_key] = val
    if "spawn_id" in event and event["spawn_id"] is not None:
        sid = event["spawn_id"]
        if not isinstance(sid, str) or not (1 <= len(sid) <= 32) or not re.fullmatch(r"[0-9a-fA-F]+", sid):
            return None
        out["spawn_id"] = sid
    if ev_type == "file_open":
        norm_t = os.path.normcase(os.path.realpath(raw_target)) if not raw_target.startswith("fd:") else raw_target
        if out.get("op") == "tamper":
            out["decoy"] = True
        elif decoy_paths_norm is not None and norm_t in decoy_paths_norm:
            out["decoy"] = True
    elif ev_type == "env_read":
        env_key = raw_target.upper() if os.name == "nt" else raw_target
        if decoy_env_names is not None and env_key in decoy_env_names:
            out["decoy"] = True
            out["decoy_id"] = raw_target
    if policy_obj is not None:
        from core import policy as policy_mod
        check_ev = dict(out)
        if ev_type == "file_open" and not raw_target.startswith("fd:"):
            check_ev["target"] = os.path.normcase(os.path.realpath(raw_target))
        out["blocked"] = policy_mod.check(check_ev, policy_obj) is not None
    elif out.get("op") == "tamper":
        out["blocked"] = True
    elif ev_type == "file_open" and not raw_target.startswith("fd:"):
        from core import policy as policy_mod
        norm_t = os.path.normcase(os.path.realpath(raw_target))
        if _policy_sensitive(policy_mod, norm_t, secrets_root, protected_paths):
            out["blocked"] = True
    return out


def _policy_sensitive(policy_mod, norm_t: str, secrets_root: str | None, protected_paths: tuple[str, ...]) -> bool:
    return policy_mod._is_sensitive_path(norm_t, sec_root=secrets_root, protected_paths=protected_paths)


_VALID_PROFILES = frozenset({"local", "multi-tenant", "external"})


def deployment_profile() -> str:
    """Return the validated MIRAGE_DEPLOYMENT_PROFILE (default 'local')."""
    raw = os.environ.get("MIRAGE_DEPLOYMENT_PROFILE", "").strip().lower()
    if not raw:
        return "local"
    if raw in _VALID_PROFILES:
        return raw
    raise ValueError(
        f"Invalid MIRAGE_DEPLOYMENT_PROFILE value: {raw!r} (expected one of: local, multi-tenant, external)"
    )


def is_docker_required() -> bool:
    """Parse MIRAGE_REQUIRE_DOCKER strictly; fail closed on malformed values."""
    raw = os.environ.get("MIRAGE_REQUIRE_DOCKER", "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    raise ValueError(f"Invalid MIRAGE_REQUIRE_DOCKER value: {raw!r} (expected 1/true/yes/on or 0/false/no/off)")


def is_strict_isolation() -> bool:
    """True when advisory in-process execution is forbidden (Docker required or external/multi-tenant)."""
    return is_docker_required() or deployment_profile() in ("multi-tenant", "external")


BUNDLED_TOOL_ROOTS = ("tools", "malicious_tools", "tests/fixtures")


def derive_untrusted(tool_dir: str) -> bool:
    """True unless ``tool_dir`` is a bundled tool inside the repo.

    Single source of truth for every production caller (API, dashboard,
    access audit, hunter, sandbox): uploaded tools (``uploads/...``),
    traversal, symlinked escapes and anything outside the bundled
    roots are untrusted by default.  A symlink anywhere on the path --
    the tool folder, an intermediate component, ``tool.py`` itself, or
    ``manifest.json`` -- also makes it untrusted: a bundled-looking
    folder whose tool.py links to uploaded code is uploaded code, no
    matter where the folder resolves.  Callers no longer pass a
    hard-coded ``untrusted=False`` that silently bypasses the gate.
    """
    try:
        from core import policy as _policy_mod

        base = BASE_DIR.resolve()
        raw = Path(str(tool_dir))
        if not str(tool_dir) or "\x00" in str(tool_dir):
            return True
        lexical = raw if raw.is_absolute() else BASE_DIR / raw
        for candidate in (lexical, lexical / "tool.py", lexical / "manifest.json"):
            if _policy_mod.symlink_component_below_base(candidate) is not None:
                return True
        folder = lexical.resolve()
        rel = folder.relative_to(base).as_posix()
    except (ValueError, OSError):
        return True
    return not any(rel.startswith(prefix + "/") for prefix in BUNDLED_TOOL_ROOTS)

def _local_untrusted_override() -> bool:
    """Operator opt-in for local untrusted runs; malformed values fail closed.

    One aligned override everywhere (runner and sandbox): the canonical
    ``MIRAGE_ALLOW_LOCAL_UNTRUSTED`` plus legacy ``MIRAGE_ALLOW_LOCAL``.
    """
    # Canonical var, when set at all, decides alone: an explicit
    # MIRAGE_ALLOW_LOCAL_UNTRUSTED=false must win over a legacy
    # MIRAGE_ALLOW_LOCAL=1 left in the environment (and vice versa a
    # malformed canonical value fails closed, never falls through).
    raw = os.environ.get("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "").strip().lower()
    if raw:
        return raw in ("1", "true", "yes", "on")
    raw = os.environ.get("MIRAGE_ALLOW_LOCAL", "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def effective_untrusted(tool_dir: str, untrusted: bool | None = None,
                        allow_local: bool = False) -> bool:
    """Resolve explicit flag / operator consent / derived trust.

    Explicit ``untrusted=True`` always wins. ``allow_local=True`` is explicit
    operator consent for a derived-untrusted tool (e.g. dashboard upload
    checkbox) and only applies when no explicit flag was given.
    """
    if untrusted is not None:
        return bool(untrusted)
    if allow_local:
        return False
    return derive_untrusted(tool_dir)


def enforce_local_allowed(tool_dir: str, untrusted: bool | None = None,
                          allow_local: bool = False) -> None:
    """Fail closed when advisory in-process execution is disallowed.

    ``untrusted=None`` (the default for every production caller) derives
    trust from the tool location instead of assuming trusted.
    """
    if is_strict_isolation():
        raise PermissionError(
            f"MIRAGE strict isolation ({deployment_profile()}) / MIRAGE_REQUIRE_DOCKER forbids advisory "
            f"in-process execution for {tool_dir!r}; use mode='docker'."
        )
    if effective_untrusted(tool_dir, untrusted, allow_local) and not _local_untrusted_override():
        raise PermissionError(
            f"Refusing to run untrusted tool {tool_dir!r} in advisory mode='local'. "
            "Use mode='docker' for OS-enforced isolation (or set MIRAGE_ALLOW_LOCAL_UNTRUSTED=1 for local dev only)."
        )


def run_tool(tool_dir, args=None, timeout=30, on_event=None, policy=None,
             extra_env=None, fake_date=None, home_files=None, clean_env=True,
             untrusted: bool | None = None, allow_local: bool = False):
    """on_event is called for each event. A policy (see core/policy.py) turns on blocking."""
    enforce_local_allowed(tool_dir, untrusted=untrusted, allow_local=allow_local)
    sqlite_local_mode = monitor.effective_sqlite_local_mode()
    base_resolved = BASE_DIR.resolve()
    # Lexical path, not resolved: resolving first would erase the
    # symlink evidence.  A symlinked tool folder / tool.py /
    # manifest.json is refused outright in local mode, even with
    # operator consent for an untrusted tool -- consent covers where
    # the code lives, not a redirect to different code than the
    # manifest/policy were validated against.
    from core import policy as policy_mod
    _raw_tool_dir = Path(str(tool_dir))
    lexical_folder = _raw_tool_dir if _raw_tool_dir.is_absolute() else BASE_DIR / _raw_tool_dir
    tool_file = lexical_folder / "tool.py"
    for _candidate in (lexical_folder, tool_file, lexical_folder / "manifest.json"):
        if policy_mod.symlink_component_below_base(_candidate) is not None:
            raise PermissionError(f"tool path must not contain a symlink: {tool_dir}")
    if not tool_file.resolve().is_relative_to(base_resolved):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    if not tool_file.is_file():
        raise FileNotFoundError(f"no tool at {tool_file}")
    if isinstance(policy, dict) and policy.get("manifest_sha256"):
        policy_mod.verify_manifest_integrity(tool_file.parent, policy["manifest_sha256"])
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    evidence.rotate_logs_if_needed(LOG_DIR)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    home = fake_env.create(home_files)
    home_norm = os.path.normcase(os.path.realpath(home))
    decoy_files = home_files if home_files is not None else fake_env.FILES
    decoy_paths_norm = {os.path.normcase(os.path.realpath(home / name)) for name in decoy_files}
    decoy_raw = str((extra_env or {}).get("MIRAGE_DECOY_ENV", ""))
    decoy_env_names = {(n.upper() if os.name == "nt" else n) for n in decoy_raw.split(",") if n}
    exec_id = secrets.token_urlsafe(16)
    safe_exec = "".join(c for c in exec_id[:8] if c.isalnum() or c in "-_") or "run"
    log_path = LOG_DIR / f"{tool_file.parent.parent.name}.{tool_file.parent.name}.{stamp}.{safe_exec}.jsonl"
    from core import secrets_store
    secrets_root = os.path.normcase(os.path.realpath(secrets_store.secrets_dir()))
    protected_paths = tuple(
        os.path.normcase(os.path.realpath(p))
        for p in (
            os.getenv("MIRAGE_OPERATOR_TOKEN_FILE", ""),
            os.getenv("MIRAGE_DB_KEY_FILE", ""),
            os.getenv("MIRAGE_EVIDENCE_KEY_FILE", ""),
            os.getenv("MIRAGE_EVIDENCE_KEYRING_FILE", ""),
            os.getenv("MIRAGE_SESSION_SECRET_FILE", ""),
            os.getenv("MIRAGE_REVOCATIONS_FILE", ""),
            *secrets_store.db_protected_paths(),
            str(LOG_DIR),
            str(log_path),
        )
        if p and p.strip()
    )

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

    tamper_count = 0
    tamper_suppressed = 0
    accepted_events = 0
    events_capped = False
    spawn_states: dict[str, dict] = {}
    native_load_unmonitored = False
    sqlite_unmonitored = False
    ipc_premature_eof = False
    ipc_state = STATE_INITIALIZING
    ipc_authenticated = False
    ipc_finalized = False
    ipc_reason = "not_started"

    def _set_state(new_state: str, reason: str = "") -> None:
        nonlocal ipc_state, ipc_reason
        # Terminal FAILED state cannot be downgraded to VERIFIED or INCOMPLETE.
        if ipc_state == STATE_FAILED and new_state != STATE_FAILED:
            return
        ipc_state = new_state
        if reason:
            ipc_reason = reason

    def _record_tamper(reason: str):
        nonlocal tamper_count, tamper_suppressed
        with ev_lock:
            _set_state(STATE_FAILED, reason)
            if tamper_count >= MAX_TAMPER_EVENTS:
                tamper_suppressed += 1
                return
            tamper_count += 1
            tamper_ev = {
                "time": datetime.now().isoformat(),
                "event": "tamper",
                "target": f"tamper:{reason}",
                "decoy": False,
                "blocked": True,
            }
            writer.append(tamper_ev)
            events.append(tamper_ev)

    def _receive_events():
        nonlocal accepted_events, events_capped, ipc_premature_eof, ipc_authenticated, ipc_finalized
        nonlocal native_load_unmonitored, sqlite_unmonitored
        unauth_conns = 0
        while not stop_accepting.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                if not ipc_finalized:
                    ipc_premature_eof = True
                    _set_state(STATE_INCOMPLETE, "ipc_never_finalized")
                return
            with conn:
                auth_deadline = time.monotonic() + MAX_IPC_AUTH_TIMEOUT_SEC
                auth_iter = _iter_bounded_ipc_lines(
                    conn, MAX_IPC_AUTH_BYTES, auth_mode=True, deadline=auth_deadline
                )
                try:
                    auth_line, auth_err = next(auth_iter)
                except StopIteration:
                    auth_line, auth_err = None, "ipc_auth_eof"
                if auth_err or not isinstance(auth_line, str) or not hmac.compare_digest(auth_line.rstrip("\r\n"), sink_token):
                    unauth_conns += 1
                    _record_tamper(auth_err or "ipc_auth_failed")
                    if unauth_conns >= MAX_UNAUTH_IPC_CONNS:
                        _record_tamper("ipc_auth_flood")
                        return
                    continue
                if ipc_authenticated or ipc_finalized:
                    _record_tamper("ipc_duplicate_conn")
                    continue
                ipc_authenticated = True
                _set_state(STATE_AUTHENTICATED, "authenticated")
                conn.settimeout(timeout + 2)
                expected_ipc_seq = 0
                consecutive_bad = 0
                ipc_key = sink_token.encode("utf-8")
                try:
                    for line, frame_err in _iter_bounded_ipc_lines(conn, MAX_IPC_FRAME_BYTES):
                        if stop_accepting.is_set():
                            break
                        if frame_err is not None:
                            if frame_err in ("premature_eof_partial_frame", "incomplete_ipc_frame"):
                                ipc_premature_eof = True
                            _record_tamper(frame_err)
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        raw = (line or "").strip()
                        if not raw:
                            continue
                        try:
                            frame = json.loads(raw)
                        except json.JSONDecodeError:
                            _record_tamper("malformed_ipc_frame")
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        if not isinstance(frame, dict):
                            _record_tamper("unauthenticated_ipc_frame:not_dict")
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        if frame.get("exec_id") != exec_id:
                            _record_tamper("unauthenticated_ipc_frame:exec_id")
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        got_seq = frame.get("seq")
                        if isinstance(got_seq, bool) or not isinstance(got_seq, int) or got_seq != expected_ipc_seq:
                            if isinstance(got_seq, bool):
                                seq_diag = f"bool:{got_seq}"
                            elif isinstance(got_seq, int):
                                seq_diag = str(got_seq) if -10**9 <= got_seq <= 10**9 else "int:overflow"
                            elif isinstance(got_seq, float):
                                seq_diag = "float"
                            elif isinstance(got_seq, str):
                                seq_diag = f"str:len={len(got_seq)}"
                            else:
                                seq_diag = f"type:{type(got_seq).__name__[:16]}"
                            _record_tamper(f"unauthenticated_ipc_frame:seq_got={seq_diag}_exp={expected_ipc_seq}"[:96])
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        if not isinstance(frame.get("ipc_mac"), str):
                            _record_tamper("unauthenticated_ipc_frame:mac_type")
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        if frame.get("type") == "exec_end":
                            end_msg = f"{exec_id}:{expected_ipc_seq}:exec_end".encode("utf-8")
                            expected_end_mac = hmac.new(ipc_key, end_msg, hashlib.sha256).hexdigest()
                            if not hmac.compare_digest(frame["ipc_mac"], expected_end_mac):
                                _record_tamper("ipc_end_mac_mismatch")
                                break
                            if ipc_finalized:
                                _record_tamper("duplicate_finalization")
                                break
                            ipc_finalized = True
                            expected_ipc_seq += 1
                            _set_state(STATE_FINALIZING, "finalized")
                            consecutive_bad = 0
                            continue
                        if ipc_finalized:
                            _record_tamper("post_finalization_frame")
                            break
                        if not isinstance(frame.get("event"), dict):
                            _record_tamper("unauthenticated_ipc_frame")
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        body_json = json.dumps(frame["event"], sort_keys=True, separators=(",", ":"))
                        msg = f"{exec_id}:{expected_ipc_seq}:{body_json}".encode("utf-8")
                        expected_mac = hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()
                        if not hmac.compare_digest(frame["ipc_mac"], expected_mac):
                            _record_tamper("ipc_mac_mismatch")
                            consecutive_bad += 1
                            if consecutive_bad >= MAX_TAMPER_CONSECUTIVE:
                                break
                            continue
                        consecutive_bad = 0
                        expected_ipc_seq += 1
                        _set_state(STATE_COLLECTING, "collecting")
                        norm_ev = _normalize_event(
                            frame["event"],
                            home_norm,
                            decoy_paths_norm=decoy_paths_norm,
                            decoy_env_names=decoy_env_names,
                            policy_obj=policy,
                            secrets_root=secrets_root,
                            protected_paths=protected_paths,
                        )
                        if norm_ev is None:
                            _record_tamper("invalid_event_schema")
                            continue
                        if stop_accepting.is_set() or events_capped:
                            continue
                        if accepted_events >= MAX_EVENTS_PER_RUN:
                            events_capped = True
                            _record_tamper(f"events_overflow:max_events={MAX_EVENTS_PER_RUN}")
                            continue
                        accepted_events += 1
                        writer.append(norm_ev)
                        with ev_lock:
                            events.append(norm_ev)
                            pending_callbacks.append(norm_ev)
                        # Unblocked native load / sqlite use: subsequent
                        # native behaviour is unobserved, so evidence can
                        # never be verified-clean (incomplete, below).
                        if norm_ev.get("op") == "native_load" and not norm_ev.get("blocked"):
                            native_load_unmonitored = True
                        if norm_ev.get("op") == "sqlite3.connect" and not norm_ev.get("blocked"):
                            sqlite_unmonitored = True
                        if norm_ev.get("op") == "tamper":
                            # Any child tamper signal (closure flip, IPC fd,
                            # shell, sqlite authorizer/load_extension, log
                            # access) downgrades evidence to failed; the
                            # blocked label is supervisor-inferred and a
                            # tamper signal means it cannot be trusted.
                            _record_tamper("child_tamper_signal")
                        # Fail closed on any unblocked child-process creation in monitor mode:
                        # forked/spawned/exec'd children are unsupported for verified monitoring.
                        ev_target = str(norm_ev.get("target", ""))
                        if (
                            (norm_ev.get("op") == "tamper" and ev_target in ("process_fork_unmonitored", "monitor_state_tamper"))
                            or (
                                norm_ev.get("event") == "process_create"
                                and not norm_ev.get("blocked")
                                and ev_target.startswith(("os.fork:", "os.forkpty:"))
                            )
                        ):
                            _record_tamper("monitor_state_tamper" if ev_target == "monitor_state_tamper" else "unmonitored_fork_child")
                        elif (
                            norm_ev.get("event") == "process_create"
                            and norm_ev.get("op") != "native_load"
                        ):
                            ev_spawn_id = norm_ev.get("spawn_id")
                            if norm_ev.get("blocked"):
                                if ev_spawn_id:
                                    spawn_states[ev_spawn_id] = {"state": "blocked", "target": ev_target, "policy_allowed": False}
                            elif norm_ev.get("op") == "spawn_failed":
                                if ev_spawn_id and ev_spawn_id in spawn_states:
                                    spawn_states[ev_spawn_id]["state"] = "failed"
                            elif ev_spawn_id:
                                explicitly_allowed = isinstance(policy, dict) and bool(policy.get("processes"))
                                if explicitly_allowed:
                                    spawn_states[ev_spawn_id] = {"state": "allowed", "target": ev_target, "policy_allowed": True}
                                else:
                                    spawn_states.setdefault(
                                        ev_spawn_id,
                                        {"state": "pending", "target": ev_target, "policy_allowed": False},
                                    )
                            else:
                                _record_tamper("unmonitored_child_process")
                except OSError:
                    if not ipc_finalized:
                        ipc_premature_eof = True
                        _set_state(STATE_INCOMPLETE, "ipc_socket_error")
                if not ipc_finalized:
                    ipc_premature_eof = True
                    _set_state(STATE_INCOMPLETE, "ipc_eof_before_finalization")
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
    worker_crashed = False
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
            _MIRAGE_TREE_ID=exec_id,
        )
        for secret_key in ("LLM_API_KEY", "MIRAGE_API_TOKEN", "MIRAGE_SESSION_SECRET", "MIRAGE_EVIDENCE_KEY", "MIRAGE_EVIDENCE_KEY_FILE", "MIRAGE_DB_KEY", "MIRAGE_DB_KEY_FILE", "MIRAGE_DB_PATH", "MIRAGE_LAUNCH_TOKEN", "MIRAGE_OPERATOR_TOKEN_FILE", "MIRAGE_SECRETS_DIR"):
            env.pop(secret_key, None)
        # Reserved names a caller/grant must never override: fake-home and
        # supervisor identity, PATH/loader/interpreter search (native code
        # injection before the monitor installs), and MIRAGE_* control vars
        # (except the decoy-name list local_run passes through).
        _reserved_env = {
            "HOME", "USERPROFILE", "MIRAGE_FAKE_HOME", "_MIRAGE_TREE_ID",
            "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR",
            "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
            "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
            "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONBREAKPOINT",
            "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "BASH_ENV",
            "GLIBC_TUNABLES", "LIBPATH", "SHLIB_PATH", "NODE_PATH",
            "RUBYLIB", "PERL5LIB", "PERLLIB", "CLASSPATH", "ENV",
            "ZDOTDIR", "CURL_HOME", "WGETRC", "OPENSSL_CONF",
            "SSLKEYLOGFILE", "XDG_CONFIG_HOME", "APPDATA",
        }
        _reserved_prefixes = ("LD_", "DYLD_", "GIT_", "_RLD_", "PYTHON")
        def _is_reserved_env(upper: str) -> bool:
            if upper in _reserved_env:
                return True
            if upper.startswith(_reserved_prefixes):
                return upper not in ("PYTHONIOENCODING", "PYTHONNOUSERSITE",
                                     "PYTHONDONTWRITEBYTECODE")
            return False
        for _loader_key in list(env):
            if _is_reserved_env(_loader_key.upper()) and _loader_key.upper() not in (
                    "HOME", "USERPROFILE", "MIRAGE_FAKE_HOME", "_MIRAGE_TREE_ID",
                    "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR"):
                env.pop(_loader_key, None)
        for name, value in (extra_env or {}).items():
            upper = str(name).upper()
            if _is_reserved_env(upper) or (upper.startswith("MIRAGE_") and upper != "MIRAGE_DECOY_ENV"):
                continue
            env.pop(name, None) if value is None else env.update({name: value})
        # Enforce validated SQLite local-mode policy after extra_env so callers cannot override it.
        env["MIRAGE_DENY_SQLITE_LOCAL"] = "1" if sqlite_local_mode != "advisory_allowed" else "0"
        env.pop("MIRAGE_DB_PATH", None)
        runtime_secrets = redact.collect_runtime_secrets(extra_env, extra_secrets=(sink_token,))
        tree = proctree.ProcessTree(tree_id=exec_id)
        containment_mode = tree.containment_mode
        containment_guarantee = tree.containment_guarantee
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "core.wrapper",
             str(tool_file), json.dumps(args or {}), "-", json.dumps(policy), fake_date or ""],
            cwd=BASE_DIR, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            close_fds=True, **tree.popen_kwargs(timeout=timeout),
        )
        tree.attach(proc)
        if proc.stdin is not None:
            try:
                boot = json.dumps({
                    "sink_addr": f"127.0.0.1:{port}",
                    "sink_token": sink_token,
                    "exec_id": exec_id,
                    "secrets_root": secrets_root,
                    "protected_paths": list(protected_paths),
                }) + "\n"
                proc.stdin.write(boot)
                proc.stdin.flush()
                proc.stdin.close()
            except OSError:
                pass
        out_chunks: list[str] = []
        err_chunks: list[str] = []
        t_out = threading.Thread(target=_drain_stream_bounded, args=(proc.stdout, MAX_STDIO_BYTES, out_chunks), daemon=True)
        t_err = threading.Thread(target=_drain_stream_bounded, args=(proc.stderr, MAX_STDIO_BYTES, err_chunks), daemon=True)
        t_out.start()
        t_err.start()
        deadline = time.monotonic() + timeout
        try:
            while True:
                rc = proc.poll()
                if rc is not None:
                    break
                _flush_callbacks()
                if time.monotonic() > deadline:
                    raise subprocess.TimeoutExpired(proc.args, timeout)
                time.sleep(0.05)
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            out = out_chunks[0] if out_chunks else ""
            err = err_chunks[0] if err_chunks else ""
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
                worker_crashed = True
                output = {"result": None, "error": redact.redact_text(err[-500:], runtime_secrets) or "worker crashed"}
        finally:
            if (
                proc.poll() is None
                or tree.active_count() > 0
                or containment_guarantee not in ("kernel_job_object", "kernel_cgroup_v2")
            ):
                term_res = tree.terminate()
                if not timed_out or not tree_clean:
                    tree_clean = term_res["tree_terminated"]
                    term_status = term_res["status"]
                if not term_res["tree_terminated"] and not timed_out:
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
            t_out.join(timeout=1)
            t_err.join(timeout=1)
        if output.get("error"):
            output["error"] = redact.sanitize_output(str(output["error"]), runtime_secrets, redact_keys=True)
        if output.get("result") is not None:
            output["result"] = redact.sanitize_output(output["result"], runtime_secrets, redact_keys=True)
        recv_thread.join(timeout=3)
        _flush_callbacks()
        unresolved_spawns = [sid for sid, st in spawn_states.items() if st["state"] == "pending"]
        policy_allowed_spawns = [sid for sid, st in spawn_states.items() if st["state"] == "allowed"]
        unmonitored_allowed_child = bool(policy_allowed_spawns)
        if unresolved_spawns:
            _record_tamper("unmonitored_child_process")
        if tamper_suppressed > 0:
            writer.append({
                "time": datetime.now().isoformat(),
                "event": "tamper",
                "target": f"tamper:suppressed_excess:{tamper_suppressed}",
                "decoy": False,
                "blocked": True,
            })
        tamper_detected = bool(tamper_count > 0 or events_capped or ipc_state == STATE_FAILED)
        if timed_out:
            fin_status = "timeout"
        elif tamper_detected:
            fin_status = "failed"
        elif worker_crashed or ipc_premature_eof or not ipc_finalized or ipc_state != STATE_FINALIZING:
            fin_status = "incomplete"
        elif native_load_unmonitored or sqlite_unmonitored or unmonitored_allowed_child:
            # Policy authorized the executable / native load / sqlite use,
            # but in-process hooks cannot observe what native code, SQLite,
            # or a child process does next. Downgrade completeness without
            # conflating authorization with tampering.
            fin_status = "incomplete"
            _set_state(STATE_INCOMPLETE,
                       "native_load_unmonitored" if native_load_unmonitored
                       else "sqlite_advisory_unmonitored" if sqlite_unmonitored
                       else "unmonitored_allowed_child")
        else:
            fin_status = "ok"
        writer.finalize(status=fin_status)
    finally:
        stop_accepting.set()
        if tree is not None:
            if tree.active_count() > 0:
                tree.terminate()
            tree.close()
        srv.close()
        writer.close()
        fake_env.destroy(home)

    ver_res = evidence.verify_log_status(log_path, expected_exec_id=exec_id)
    evidence_verified = (
        fin_status == "ok"
        and bool(ver_res["valid"])
        and not tamper_detected
        and not events_capped
        and ipc_authenticated
        and ipc_finalized
    )
    if evidence_verified:
        final_state = STATE_VERIFIED
        evidence_status = "verified"
        evidence_reason = "ok"
        verified_events = ver_res["events"]
    else:
        final_state = (
            STATE_FAILED
            if (tamper_detected or fin_status == "failed" or ver_res["status"] in ("invalid", "verification_error"))
            else STATE_INCOMPLETE
        )
        evidence_status = fin_status if fin_status in ("failed", "incomplete", "timeout") else ver_res["status"]
        evidence_reason = ipc_reason if (ipc_reason and ipc_reason not in ("ok", "finalized", "not_started")) else ver_res["reason"]
        verified_events = ver_res["events"] if ver_res["valid"] else list(events)
        if not timed_out and not any(e.get("event") == "tamper" or e.get("op") == "tamper" for e in verified_events):
            verified_events.append({
                "time": datetime.now().isoformat(),
                "event": "tamper",
                "target": f"tamper:evidence_{evidence_status}",
                "decoy": False,
                "blocked": True,
            })
    sqlite_blocked_attempt_observed = any(
        isinstance(e, dict)
        and e.get("event") == "file_open"
        and bool(e.get("blocked"))
        and (
            e.get("op") == "sqlite3.connect"
            or str(e.get("target", "")).startswith(
                ("sqlite3_connect_denied_local", "sqlite_attach:", "sqlite_authorizer_")
            )
        )
        for e in verified_events
    )
    return {
        **output,
        "events": verified_events,
        "log": str(log_path),
        "exec_id": exec_id,
        "evidence_verified": evidence_verified,
        "evidence_status": evidence_status,
        "evidence_integrity_status": "chain_intact" if evidence_verified else evidence_status,
        "evidence_state": final_state,
        "evidence_reason": evidence_reason,
        "tamper_detected": tamper_detected,
        "tamper_count": tamper_count,
        "evidence_summary": (
            "advisory_in_process (log chain intact; not tamper-proof against hostile same-process Python)"
            if evidence_verified
            else f"advisory_in_process ({evidence_status}: {evidence_reason})"
        ),
        "timed_out": timed_out,
        "tree_terminated": tree_clean,
        "termination_status": term_status,
        "containment_mode": containment_mode,
        "containment_guarantee": containment_guarantee,
        "enforcement_mode": "advisory_in_process",
        "sqlite_confinement": "advisory_in_process",
        "sqlite_local_mode": sqlite_local_mode,
        "sqlite_blocked_attempt_observed": sqlite_blocked_attempt_observed,
        "sqlite_confinement_verified": False,
        "unresolved_spawn_count": len(unresolved_spawns),
        "policy_allowed_spawn_count": len(policy_allowed_spawns),
        "unmonitored_allowed_child": unmonitored_allowed_child,
        "native_load_unmonitored": native_load_unmonitored,
        "sqlite_unmonitored": sqlite_unmonitored,
        # "blocked" per event is derived by the supervisor from policy; it
        # is observed only insofar as the in-process monitor raised before
        # the access. Tamper signals downgrade evidence to failed above.
        "blocked_enforcement": "advisory_in_process_policy_inferred",
        "evidence_completeness": (
            "incomplete_native_load" if native_load_unmonitored
            else "incomplete_sqlite_advisory" if sqlite_unmonitored
            else "incomplete_unmonitored_allowed_child" if unmonitored_allowed_child
            else ("complete_in_process_advisory" if evidence_verified else "incomplete_or_tampered")
        ),
        "evidence_trust": "advisory_in_process_ipc",
        "evidence_trust_class": "advisory_in_process",
        "ipc_in_process_secret": True,
        "events_unforgeable": False,
        "tamper_resistant": False,
        "hostile_code_contained": False,
        "advisory": True,
        "strong_isolation": False,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    rep = run_tool(sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:]))
    for event in rep["events"]:
        print(json.dumps(event))
    print("result:", rep["result"], "| error:", rep["error"])
    print("log:", rep["log"])
