"""Supervisor-owned tamper-evident evidence log with keyed HMAC-SHA256 integrity chaining."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path

_PROCESS_KEY = secrets.token_bytes(32)
GENESIS_MAC = "GENESIS"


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

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def verify_log(
    log_path: Path | str,
    expected_exec_id: str | None = None,
    key: bytes | None = None,
) -> list[dict]:
    """Verify every record's HMAC, sequence number, prev_mac chain, and exec_id.

    Returns the list of verified event payloads, or raises EvidenceTamperedError.
    """
    path = Path(log_path)
    if not path.is_file():
        raise EvidenceTamperedError(f"evidence log not found: {path}")
    verify_key = get_evidence_key(key)
    events: list[dict] = []
    expected_seq = 0
    expected_prev = GENESIS_MAC
    seen_exec_id = expected_exec_id

    lines = path.read_text(encoding="utf-8").splitlines()
    for idx, raw_line in enumerate(lines):
        if not raw_line.strip():
            raise EvidenceTamperedError(f"blank line at record {idx}")
        try:
            rec = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise EvidenceTamperedError(f"malformed JSON at record {idx}") from exc
        if not isinstance(rec, dict):
            raise EvidenceTamperedError(f"non-object record at {idx}")
        for field in ("seq", "exec_id", "prev_mac", "payload", "mac"):
            if field not in rec:
                raise EvidenceTamperedError(f"missing {field!r} at record {idx} (unauthenticated event)")
        seq = rec["seq"]
        exec_id = rec["exec_id"]
        prev_mac = rec["prev_mac"]
        payload = rec["payload"]
        mac = rec["mac"]
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            raise EvidenceTamperedError(f"invalid or out-of-order seq at record {idx}: got {seq!r}, expected {expected_seq}")
        if not isinstance(exec_id, str) or not exec_id:
            raise EvidenceTamperedError(f"invalid exec_id at record {idx}")
        if seen_exec_id is None:
            seen_exec_id = exec_id
        elif exec_id != seen_exec_id:
            raise EvidenceTamperedError(f"exec_id mismatch at record {idx}: {exec_id!r} != {seen_exec_id!r}")
        if prev_mac != expected_prev:
            raise EvidenceTamperedError(f"broken integrity chain at record {idx}")
        if not isinstance(payload, dict) or not isinstance(mac, str):
            raise EvidenceTamperedError(f"invalid payload/mac at record {idx}")
        expected_mac = _compute_mac(verify_key, seq, exec_id, prev_mac, payload)
        if not hmac.compare_digest(mac, expected_mac):
            raise EvidenceTamperedError(f"HMAC verification failed at record {idx}")
        events.append(payload)
        expected_prev = mac
        expected_seq += 1
    return events
