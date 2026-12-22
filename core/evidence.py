"""Supervisor-owned tamper-evident evidence log with keyed HMAC-SHA256 integrity chaining."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from datetime import datetime
from pathlib import Path

_PROCESS_KEY = secrets.token_bytes(32)
GENESIS_MAC = "GENESIS"
MAX_LOG_BYTES = 16 * 1024 * 1024


class EvidenceTamperedError(ValueError):
    """Raised when an evidence log fails integrity, sequence, or provenance verification."""


def get_evidence_key(key: bytes | None = None) -> bytes:
    """Return the supervisor-only HMAC key (never exposed to monitored child processes)."""
    if key is not None:
        return key
    env_val = os.getenv("MIRAGE_EVIDENCE_KEY", "")
    if env_val:
        return hashlib.sha256(env_val.encode("utf-8")).digest()
    return _PROCESS_KEY


def _canonical_record_bytes(seq: int, exec_id: str, prev_mac: str, payload: dict) -> bytes:
    body = {
        "seq": seq,
        "exec_id": exec_id,
        "prev_mac": prev_mac,
        "payload": payload,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _compute_mac(key: bytes, seq: int, exec_id: str, prev_mac: str, payload: dict) -> str:
    return hmac.new(key, _canonical_record_bytes(seq, exec_id, prev_mac, payload), hashlib.sha256).hexdigest()


class EvidenceWriter:
    """Thread-safe parent-supervisor writer that chains every event with HMAC-SHA256."""

    def __init__(self, log_path: Path | str, exec_id: str | None = None, key: bytes | None = None):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.exec_id = exec_id or secrets.token_urlsafe(16)
        self._key = get_evidence_key(key)
        self._seq = 0
        self._prev_mac = GENESIS_MAC
        self._lock = threading.Lock()
        self._fh = open(self.log_path, "a", encoding="utf-8")
        try:
            os.chmod(self.log_path, 0o600)
        except OSError:
            pass

    def append(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("evidence payload must be a dict")
        with self._lock:
            mac = _compute_mac(self._key, self._seq, self.exec_id, self._prev_mac, payload)
            envelope = {
                "seq": self._seq,
                "exec_id": self.exec_id,
                "prev_mac": self._prev_mac,
                "payload": payload,
                "mac": mac,
            }
            self._fh.write(json.dumps(envelope, ensure_ascii=True) + "\n")
            self._fh.flush()
            self._prev_mac = mac
            self._seq += 1
            return envelope

    def finalize(self, status: str = "complete", detail: str = "") -> dict:
        """Append the trusted execution-completion record required by verify_log."""
        return self.append({
            "time": datetime.now().isoformat(),
            "event": "runner_control",
            "target": f"exec_complete:{status}" + (f":{detail}" if detail else ""),
            "decoy": False,
            "blocked": False,
        })

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def _is_finalization_event(payload: dict) -> bool:
    return (
        isinstance(payload, dict)
        and payload.get("event") == "runner_control"
        and str(payload.get("target", "")).startswith("exec_complete:")
    )


def verify_log_status(
    log_path: Path | str,
    expected_exec_id: str | None = None,
    key: bytes | None = None,
    require_complete: bool = True,
) -> dict:
    """Verify an evidence log without crashing, returning structured status and verified events.

    status values: 'verified', 'incomplete', 'invalid', 'unavailable'.
    """
    path = Path(log_path)
    try:
        if not path.is_file():
            return {"status": "unavailable", "valid": False, "events": [], "reason": "evidence log not found", "exec_id": expected_exec_id, "count": 0}
        size = path.stat().st_size
    except OSError as exc:
        return {"status": "unavailable", "valid": False, "events": [], "reason": f"evidence log inaccessible: {type(exc).__name__}", "exec_id": expected_exec_id, "count": 0}

    if size == 0:
        return {"status": "incomplete", "valid": False, "events": [], "reason": "evidence log is empty (truncated)", "exec_id": expected_exec_id, "count": 0}
    if size > MAX_LOG_BYTES:
        return {"status": "invalid", "valid": False, "events": [], "reason": "evidence log exceeds maximum size", "exec_id": expected_exec_id, "count": 0}

    try:
        raw_bytes = path.read_bytes()
        text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {"status": "invalid", "valid": False, "events": [], "reason": f"unreadable or corrupted evidence encoding ({type(exc).__name__})", "exec_id": expected_exec_id, "count": 0}

    verify_key = get_evidence_key(key)
    events: list[dict] = []
    expected_seq = 0
    expected_prev = GENESIS_MAC
    seen_exec_id = expected_exec_id

    lines = text.splitlines()
    if not lines:
        return {"status": "incomplete", "valid": False, "events": [], "reason": "evidence log is empty (truncated)", "exec_id": expected_exec_id, "count": 0}

    for idx, raw_line in enumerate(lines):
        if not raw_line.strip():
            return {"status": "invalid", "valid": False, "events": [], "reason": f"blank line at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        try:
            rec = json.loads(raw_line)
        except Exception:
            return {"status": "invalid", "valid": False, "events": [], "reason": f"malformed JSON at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        if not isinstance(rec, dict):
            return {"status": "invalid", "valid": False, "events": [], "reason": f"non-object record at {idx}", "exec_id": seen_exec_id, "count": len(events)}
        for field in ("seq", "exec_id", "prev_mac", "payload", "mac"):
            if field not in rec:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"missing {field!r} at record {idx} (unauthenticated event)", "exec_id": seen_exec_id, "count": len(events)}
        seq = rec["seq"]
        exec_id = rec["exec_id"]
        prev_mac = rec["prev_mac"]
        payload = rec["payload"]
        mac = rec["mac"]
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid or out-of-order seq at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        if not isinstance(exec_id, str) or not exec_id:
            return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid exec_id at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        if seen_exec_id is None:
            seen_exec_id = exec_id
        elif exec_id != seen_exec_id:
            return {"status": "invalid", "valid": False, "events": [], "reason": f"exec_id mismatch at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        if prev_mac != expected_prev:
            return {"status": "invalid", "valid": False, "events": [], "reason": f"broken integrity chain at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        if not isinstance(payload, dict) or not isinstance(mac, str):
            return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid payload/mac at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        expected_mac = _compute_mac(verify_key, seq, exec_id, prev_mac, payload)
        if not hmac.compare_digest(mac, expected_mac):
            return {"status": "invalid", "valid": False, "events": [], "reason": f"HMAC verification failed at record {idx}", "exec_id": seen_exec_id, "count": len(events)}
        events.append(payload)
        expected_prev = mac
        expected_seq += 1

    if require_complete and not _is_finalization_event(events[-1]):
        return {"status": "incomplete", "valid": False, "events": [], "reason": "missing execution finalization record (log truncated or incomplete)", "exec_id": seen_exec_id, "count": len(events)}

    return {"status": "verified", "valid": True, "events": events, "reason": "ok", "exec_id": seen_exec_id, "count": len(events)}


def verify_log(
    log_path: Path | str,
    expected_exec_id: str | None = None,
    key: bytes | None = None,
    require_complete: bool = True,
) -> list[dict]:
    """Verify every record's HMAC, sequence, chain, exec_id, and completion record."""
    res = verify_log_status(log_path, expected_exec_id=expected_exec_id, key=key, require_complete=require_complete)
    if not res["valid"]:
        raise EvidenceTamperedError(res["reason"])
    return res["events"]
