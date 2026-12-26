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

_KEY_LOCK = threading.RLock()
_ROTATE_LOCK = threading.Lock()
_CACHED_FILE_KEY: bytes | None = None
GENESIS_MAC = "GENESIS"
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_RECORD_BYTES = 256 * 1024


class EvidenceTamperedError(ValueError):
    """Raised when an evidence log fails integrity, sequence, or provenance verification."""


def _key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:12]


def _default_key_path() -> Path:
    from core import secrets_store
    return secrets_store.resolve_secret_path(
        "evidence_key",
        env_var="MIRAGE_EVIDENCE_KEY_FILE",
        legacy_filename=".evidence_key",
    )


def _keyring_path() -> Path:
    from core import secrets_store
    return secrets_store.resolve_secret_path(
        "evidence_keyring.json",
        env_var="MIRAGE_EVIDENCE_KEYRING_FILE",
    )


def _load_keyring() -> dict[str, bytes]:
    from core import secrets_store
    kr_path = _keyring_path()
    secrets_store.validate_secret_file(kr_path)
    if not kr_path.is_file():
        return {}
    data = json.loads(kr_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise EvidenceTamperedError("corrupted evidence keyring: expected JSON object")
    out: dict[str, bytes] = {}
    for kid, hex_val in data.items():
        if not isinstance(kid, str) or len(kid) != 12 or not isinstance(hex_val, str):
            raise EvidenceTamperedError(f"corrupted keyring entry for kid={kid!r}")
        key_bytes = secrets_store.validate_hex_key(hex_val, min_bytes=32, path=kr_path)
        if _key_id(key_bytes) != kid:
            raise EvidenceTamperedError(f"keyring kid mismatch for {kid!r}")
        out[kid] = key_bytes
    return out


def rotate_evidence_key() -> str:
    """Rotate the persisted evidence HMAC key while retaining prior keys for historical verification."""
    global _CACHED_FILE_KEY
    from core import secrets_store
    if os.getenv("MIRAGE_EVIDENCE_KEY", ""):
        raise RuntimeError("Cannot rotate static MIRAGE_EVIDENCE_KEY environment variable; unset it to use file-backed key rotation")
    with _KEY_LOCK:
        kr_path = _keyring_path()
        lfd = secrets_store.acquire_file_lock(kr_path.parent / ".evidence_key.lock")
        try:
            old_key = get_evidence_key()
            kr = _load_keyring()
            kr[_key_id(old_key)] = old_key
            new_key = secrets.token_bytes(32)
            new_kid = _key_id(new_key)
            kr[new_kid] = new_key
            secrets_store.atomic_write_secret(
                kr_path,
                (json.dumps({k: v.hex() for k, v in kr.items()}, separators=(",", ":")) + "\n").encode("utf-8"),
            )
            key_path = _default_key_path()
            secrets_store.atomic_write_secret(key_path, (new_key.hex() + "\n").encode("ascii"))
            _CACHED_FILE_KEY = new_key
            return new_kid
        finally:
            secrets_store.release_file_lock(lfd)


def rotate_logs_if_needed(log_dir: Path | str, max_files: int = 200) -> int:
    """Archive oldest finalized logs into log_dir/archive when count exceeds max_files.

    Serialized across threads (_ROTATE_LOCK) and processes (file lock), and skips
    unfinalized/active logs (require_complete=True) to prevent rotation races.
    """
    from core import secrets_store

    d = Path(log_dir)
    if not d.is_dir():
        return 0
    with _ROTATE_LOCK:
        lfd = None
        try:
            lfd = secrets_store.acquire_file_lock(d / ".rotate.lock")
            entries: list[tuple[float, Path]] = []
            for p in d.glob("*.jsonl"):
                try:
                    st_info = p.stat()
                    if p.is_file():
                        entries.append((st_info.st_mtime, p))
                except OSError:
                    continue
            entries.sort(key=lambda item: item[0])
            excess = len(entries) - max_files
            if excess <= 0:
                return 0
            arch = d / "archive"
            arch.mkdir(parents=True, exist_ok=True)
            moved = 0
            for _, p in entries[:excess]:
                try:
                    # Never archive an active/unfinalized log out from under a concurrent run.
                    st = verify_log_status(p, require_complete=True)
                    if st["valid"]:
                        os.replace(p, arch / p.name)
                        moved += 1
                except OSError:
                    continue
            return moved
        finally:
            if lfd is not None:
                secrets_store.release_file_lock(lfd)


def get_evidence_key(key: bytes | None = None) -> bytes:
    """Return the supervisor-only HMAC key (never exposed to monitored child processes)."""
    global _CACHED_FILE_KEY
    if key is not None:
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValueError("evidence key must be bytes of at least 32 bytes")
        return bytes(key)
    env_val = os.getenv("MIRAGE_EVIDENCE_KEY", "")
    if env_val:
        if len(env_val) < 16:
            raise ValueError("MIRAGE_EVIDENCE_KEY must be at least 16 characters")
        return hashlib.sha256(env_val.encode("utf-8")).digest()
    with _KEY_LOCK:
        if _CACHED_FILE_KEY is not None:
            return _CACHED_FILE_KEY
        from core import secrets_store
        key_path = _default_key_path()
        key_bytes = secrets_store.load_or_create_hex_key(key_path, min_bytes=32)
        _CACHED_FILE_KEY = key_bytes
        return key_bytes


def _canonical_record_bytes(seq: int, exec_id: str, prev_mac: str, payload: dict, kid: str = "") -> bytes:
    body: dict = {
        "seq": seq,
        "exec_id": exec_id,
        "prev_mac": prev_mac,
        "payload": payload,
    }
    if kid:
        body["kid"] = kid
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _compute_mac(key: bytes, seq: int, exec_id: str, prev_mac: str, payload: dict, kid: str = "") -> str:
    return hmac.new(key, _canonical_record_bytes(seq, exec_id, prev_mac, payload, kid=kid), hashlib.sha256).hexdigest()


class EvidenceWriter:
    """Thread-safe parent-supervisor writer that chains every event with HMAC-SHA256."""

    def __init__(self, log_path: Path | str, exec_id: str | None = None, key: bytes | None = None):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.exec_id = exec_id or secrets.token_urlsafe(16)
        self._key = get_evidence_key(key)
        self._kid = _key_id(self._key)
        self._seq = 0
        self._prev_mac = GENESIS_MAC
        self._lock = threading.Lock()
        if self.log_path.is_file() and self.log_path.stat().st_size > 0:
            existing = verify_log_status(
                self.log_path,
                expected_exec_id=exec_id,
                key=self._key,
                require_complete=False,
            )
            if not existing["valid"]:
                raise EvidenceTamperedError(f"cannot resume corrupted evidence log: {existing['reason']}")
            self.exec_id = existing["exec_id"] or self.exec_id
            self._seq = existing["count"]
            self._prev_mac = existing["last_mac"]
        self._fh = open(self.log_path, "a", encoding="utf-8")
        try:
            os.chmod(self.log_path, 0o600)
        except OSError:
            pass

    def append(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("evidence payload must be a dict")
        with self._lock:
            mac = _compute_mac(self._key, self._seq, self.exec_id, self._prev_mac, payload, kid=self._kid)
            envelope = {
                "seq": self._seq,
                "exec_id": self.exec_id,
                "kid": self._kid,
                "prev_mac": self._prev_mac,
                "payload": payload,
                "mac": mac,
            }
            line = json.dumps(envelope, ensure_ascii=True) + "\n"
            if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
                raise ValueError("evidence record exceeds MAX_RECORD_BYTES")
            self._fh.write(line)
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

    def rotate(self, archive_dir: Path | str | None = None) -> Path:
        """Finalize, archive, and start a fresh linked evidence log."""
        with self._lock:
            prev_exec_id = self.exec_id
            if self._seq > 0:
                fin_payload = {
                    "time": datetime.now().isoformat(),
                    "event": "runner_control",
                    "target": "exec_complete:rotated",
                    "decoy": False,
                    "blocked": False,
                }
                fin_mac = _compute_mac(self._key, self._seq, self.exec_id, self._prev_mac, fin_payload, kid=self._kid)
                fin_env = {
                    "seq": self._seq,
                    "exec_id": self.exec_id,
                    "kid": self._kid,
                    "prev_mac": self._prev_mac,
                    "payload": fin_payload,
                    "mac": fin_mac,
                }
                self._fh.write(json.dumps(fin_env, ensure_ascii=True) + "\n")
                self._fh.flush()
                prev_last_mac = fin_mac
            else:
                prev_last_mac = GENESIS_MAC
            if not self._fh.closed:
                self._fh.close()

            dest_dir = Path(archive_dir) if archive_dir is not None else self.log_path.parent
            dest_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            archive_path = dest_dir / f"{self.log_path.stem}.{prev_exec_id[:8]}.{stamp}.rotated.jsonl"
            os.replace(self.log_path, archive_path)
            try:
                os.chmod(archive_path, 0o600)
            except OSError:
                pass

            self.exec_id = secrets.token_urlsafe(16)
            self._seq = 0
            self._prev_mac = GENESIS_MAC
            self._fh = open(self.log_path, "a", encoding="utf-8")
            try:
                os.chmod(self.log_path, 0o600)
            except OSError:
                pass
            link_payload = {
                "time": datetime.now().isoformat(),
                "event": "runner_control",
                "target": f"rotated_from:{prev_exec_id}:{prev_last_mac}",
                "decoy": False,
                "blocked": False,
            }
            link_mac = _compute_mac(self._key, self._seq, self.exec_id, self._prev_mac, link_payload, kid=self._kid)
            link_env = {
                "seq": self._seq,
                "exec_id": self.exec_id,
                "kid": self._kid,
                "prev_mac": self._prev_mac,
                "payload": link_payload,
                "mac": link_mac,
            }
            self._fh.write(json.dumps(link_env, ensure_ascii=True) + "\n")
            self._fh.flush()
            self._prev_mac = link_mac
            self._seq += 1
            return archive_path

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def _is_finalization_event(payload: dict) -> bool:
    if not isinstance(payload, dict) or payload.get("event") != "runner_control":
        return False
    tgt = str(payload.get("target", ""))
    return tgt.startswith(("exec_complete:ok", "exec_complete:timeout", "exec_complete:complete", "exec_complete:rotated"))


def verify_log_status(
    log_path: Path | str,
    expected_exec_id: str | None = None,
    key: bytes | None = None,
    require_complete: bool = True,
) -> dict:
    """Verify an evidence log without crashing, returning structured status and verified events.

    status values: 'verified', 'incomplete', 'invalid', 'unavailable', 'verification_error'.
    """
    try:
        path = Path(log_path)
    except Exception as exc:
        return {"status": "verification_error", "valid": False, "events": [], "reason": f"invalid log path ({type(exc).__name__})", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}

    try:
        if not path.is_file():
            return {"status": "unavailable", "valid": False, "events": [], "reason": "evidence log not found", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}
        size = path.stat().st_size
    except OSError as exc:
        return {"status": "unavailable", "valid": False, "events": [], "reason": f"evidence log inaccessible: {type(exc).__name__}", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}

    if size == 0:
        return {"status": "incomplete", "valid": False, "events": [], "reason": "evidence log is empty (truncated)", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}
    if size > MAX_LOG_BYTES:
        return {"status": "invalid", "valid": False, "events": [], "reason": "evidence log exceeds maximum size", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}

    try:
        raw_bytes = path.read_bytes()
        text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {"status": "invalid", "valid": False, "events": [], "reason": f"unreadable or corrupted evidence encoding ({type(exc).__name__})", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}

    try:
        active_key = get_evidence_key(key)
        keyring = {_key_id(active_key): active_key}
        if key is None:
            keyring.update(_load_keyring())
    except Exception as exc:
        return {"status": "verification_error", "valid": False, "events": [], "reason": f"verification key error ({type(exc).__name__})", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}

    events: list[dict] = []
    expected_seq = 0
    expected_prev = GENESIS_MAC
    seen_exec_id = expected_exec_id

    try:
        lines = text.splitlines()
        if not lines:
            return {"status": "incomplete", "valid": False, "events": [], "reason": "evidence log is empty (truncated)", "exec_id": expected_exec_id, "count": 0, "last_mac": GENESIS_MAC}

        for idx, raw_line in enumerate(lines):
            if not raw_line.strip():
                return {"status": "invalid", "valid": False, "events": [], "reason": f"blank line at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if len(raw_line.encode("utf-8")) > MAX_RECORD_BYTES:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"oversized record at {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            try:
                rec = json.loads(raw_line)
            except Exception:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"malformed JSON at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if not isinstance(rec, dict):
                return {"status": "invalid", "valid": False, "events": [], "reason": f"non-object record at {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            for field in ("seq", "exec_id", "prev_mac", "payload", "mac"):
                if field not in rec:
                    return {"status": "invalid", "valid": False, "events": [], "reason": f"missing {field!r} at record {idx} (unauthenticated event)", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            seq = rec["seq"]
            exec_id = rec["exec_id"]
            prev_mac = rec["prev_mac"]
            payload = rec["payload"]
            mac = rec["mac"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid or out-of-order seq at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if not isinstance(exec_id, str) or not exec_id:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid exec_id at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if seen_exec_id is None:
                seen_exec_id = exec_id
            elif exec_id != seen_exec_id:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"exec_id mismatch at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if prev_mac != expected_prev:
                return {"status": "invalid", "valid": False, "events": [], "reason": f"broken integrity chain at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if (
                not isinstance(payload, dict)
                or not isinstance(payload.get("event"), str)
                or not payload.get("event")
                or not isinstance(payload.get("time"), str)
                or not isinstance(payload.get("target"), str)
                or not isinstance(mac, str)
            ):
                return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid payload/mac at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            rec_kid = rec.get("kid")
            if "kid" in rec and (not isinstance(rec_kid, str) or not rec_kid):
                return {"status": "invalid", "valid": False, "events": [], "reason": f"invalid kid at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            if isinstance(rec_kid, str) and rec_kid:
                verify_key = keyring.get(rec_kid)
                if verify_key is None:
                    return {"status": "verification_error", "valid": False, "events": [], "reason": f"unknown key id {rec_kid!r} at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
                mac_kid = rec_kid
            else:
                verify_key = active_key
                mac_kid = ""
            expected_mac = _compute_mac(verify_key, seq, exec_id, prev_mac, payload, kid=mac_kid)
            if not hmac.compare_digest(mac, expected_mac):
                return {"status": "invalid", "valid": False, "events": [], "reason": f"HMAC verification failed at record {idx}", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
            events.append(payload)
            expected_prev = mac
            expected_seq += 1

        if require_complete and not _is_finalization_event(events[-1]):
            return {"status": "incomplete", "valid": False, "events": [], "reason": "missing execution finalization record (log truncated or incomplete)", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}

        return {"status": "verified", "valid": True, "events": events, "reason": "ok", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}
    except Exception as exc:
        return {"status": "verification_error", "valid": False, "events": [], "reason": f"unexpected verification error ({type(exc).__name__})", "exec_id": seen_exec_id, "count": len(events), "last_mac": expected_prev}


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
