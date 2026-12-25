"""SQLite storage for submitted tools, runs and events with redaction and AEAD at rest."""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import BASE_DIR, DB_PATH
from core import redact

_DB_KEY_LOCK = threading.Lock()
_CACHED_DB_KEY: bytes | None = None
_ENC_PREFIX = "enc:v1:"


class DatabaseCryptoError(RuntimeError):
    """Raised when database encryption fails (fail-closed)."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS tools (
    id INTEGER PRIMARY KEY, path TEXT UNIQUE, manifest TEXT);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, tool_id INTEGER REFERENCES tools(id),
    created TEXT, args TEXT, result TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, run_id INTEGER REFERENCES runs(id),
    time TEXT, event TEXT, target TEXT, decoy INTEGER, mode TEXT, blocked INTEGER DEFAULT 0);
"""


def _db_key_path() -> Path:
    from core import secrets_store
    return secrets_store.resolve_secret_path(
        "db_key",
        env_var="MIRAGE_DB_KEY_FILE",
        legacy_filename=".db_key",
    )


def _db_key() -> bytes:
    global _CACHED_DB_KEY
    raw = os.getenv("MIRAGE_DB_KEY", "") or os.getenv("MIRAGE_SESSION_SECRET", "")
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    with _DB_KEY_LOCK:
        if _CACHED_DB_KEY is not None:
            return _CACHED_DB_KEY
        from core import secrets_store
        key_path = _db_key_path()
        secrets_store.ensure_private_dir(key_path.parent)
        secrets_store.validate_secret_file(key_path)
        if key_path.is_file():
            data = key_path.read_text(encoding="utf-8").strip()
            if len(data) < 64:
                raise DatabaseCryptoError(f"database encryption key file too short or corrupt: {key_path}")
            try:
                key_bytes = bytes.fromhex(data)
            except ValueError as exc:
                raise DatabaseCryptoError(f"invalid database encryption key format: {key_path}") from exc
            if len(key_bytes) < 32:
                raise DatabaseCryptoError(f"database encryption key under 32 bytes: {key_path}")
            _CACHED_DB_KEY = key_bytes
            return _CACHED_DB_KEY
        # Refuse to silently generate a new key if an encrypted database already exists without its key.
        if DB_PATH.is_file() and DB_PATH.stat().st_size > 0:
            try:
                probe = sqlite3.connect(DB_PATH, timeout=2)
                has_enc = probe.execute(
                    "SELECT 1 FROM runs WHERE args LIKE 'enc:v1:%' OR result LIKE 'enc:v1:%' OR error LIKE 'enc:v1:%' LIMIT 1"
                ).fetchone()
                probe.close()
                if has_enc:
                    raise DatabaseCryptoError("database encryption key missing for existing encrypted database")
            except sqlite3.Error:
                pass
        new_key = secrets.token_bytes(32)
        fd = None
        try:
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, (new_key.hex() + "\n").encode("ascii"))
        except FileExistsError:
            secrets_store.validate_secret_file(key_path)
            data = key_path.read_text(encoding="utf-8").strip()
            if len(data) < 64:
                raise DatabaseCryptoError(f"database encryption key file too short: {key_path}")
            _CACHED_DB_KEY = bytes.fromhex(data)
            return _CACHED_DB_KEY
        finally:
            if fd is not None:
                os.close(fd)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        _CACHED_DB_KEY = new_key
        return _CACHED_DB_KEY


def _encrypt_text(plaintext: str | None) -> str | None:
    if plaintext is None:
        return None
    if plaintext.startswith(_ENC_PREFIX):
        return plaintext
    try:
        nonce = secrets.token_bytes(12)
        ct = AESGCM(_db_key()).encrypt(nonce, plaintext.encode("utf-8"), None)
        return _ENC_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    except Exception as exc:
        raise DatabaseCryptoError(f"database encryption failed: {type(exc).__name__}") from exc


def _decrypt_text(stored: str | None) -> str | None:
    if stored is None:
        return None
    if not stored.startswith(_ENC_PREFIX):
        return redact.redact_text(stored)
    try:
        blob = base64.urlsafe_b64decode(stored[len(_ENC_PREFIX):].encode("ascii"))
        nonce, ct = blob[:12], blob[12:]
        return AESGCM(_db_key()).decrypt(nonce, ct, None).decode("utf-8")
    except Exception:
        return None


@contextmanager
def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        for p in (DB_PATH, Path(str(DB_PATH) + "-wal"), Path(str(DB_PATH) + "-shm")):
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA busy_timeout = 10000")
        con.execute("PRAGMA journal_mode = WAL")
        con.executescript(SCHEMA)
        if "blocked" not in [c["name"] for c in con.execute("PRAGMA table_info(events)")]:
            con.execute("ALTER TABLE events ADD COLUMN blocked INTEGER DEFAULT 0")  # older database
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
    finally:
        con.close()


def migrate_plaintext_records() -> dict[str, int | bool]:
    """Idempotently redact and encrypt any legacy plaintext rows in runs/events/tools, then truncate WAL."""
    migrated_runs = 0
    migrated_events = 0
    migrated_tools = 0
    with connect() as con:
        tool_rows = con.execute("SELECT id, manifest FROM tools").fetchall()
        for trow in tool_rows:
            man_s = trow["manifest"]
            if isinstance(man_s, str) and not man_s.startswith(_ENC_PREFIX):
                try:
                    clean_man = json.dumps(redact.redact_value(json.loads(man_s), redact_keys=True))
                except Exception:
                    clean_man = redact.redact_text(man_s)
                con.execute("UPDATE tools SET manifest = ? WHERE id = ?", (_encrypt_text(clean_man), trow["id"]))
                migrated_tools += 1

        rows = con.execute("SELECT id, args, result, error FROM runs").fetchall()
        for row in rows:
            args_s, res_s, err_s = row["args"], row["result"], row["error"]
            needs = (
                (args_s is not None and not str(args_s).startswith(_ENC_PREFIX))
                or (res_s is not None and not str(res_s).startswith(_ENC_PREFIX))
                or (err_s is not None and not str(err_s).startswith(_ENC_PREFIX))
            )
            if not needs:
                continue
            if args_s is not None and not str(args_s).startswith(_ENC_PREFIX):
                try:
                    args_s = json.dumps(redact.redact_value(json.loads(args_s), redact_keys=True))
                except Exception:
                    args_s = redact.redact_text(str(args_s))
            if res_s is not None and not str(res_s).startswith(_ENC_PREFIX):
                try:
                    res_s = json.dumps(redact.redact_value(json.loads(res_s), redact_keys=True))
                except Exception:
                    res_s = redact.redact_text(str(res_s))
            if err_s is not None and not str(err_s).startswith(_ENC_PREFIX):
                err_s = redact.redact_text(str(err_s))
            con.execute(
                "UPDATE runs SET args = ?, result = ?, error = ? WHERE id = ?",
                (_encrypt_text(args_s), _encrypt_text(res_s), _encrypt_text(err_s), row["id"]),
            )
            migrated_runs += 1

        ev_rows = con.execute("SELECT id, target FROM events").fetchall()
        for erow in ev_rows:
            tgt = erow["target"]
            if isinstance(tgt, str) and not tgt.startswith(_ENC_PREFIX):
                clean_tgt = redact.redact_text(tgt)
                con.execute("UPDATE events SET target = ? WHERE id = ?", (_encrypt_text(clean_tgt), erow["id"]))
                migrated_events += 1
    # Checkpoint WAL so old plaintext frames are flushed/truncated from the WAL file.
    con2 = sqlite3.connect(DB_PATH, timeout=10)
    try:
        con2.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con2.close()
    verified = verify_db_encryption()
    return {
        "migrated_runs": migrated_runs,
        "migrated_events": migrated_events,
        "migrated_tools": migrated_tools,
        "verified": verified,
    }


def verify_db_encryption() -> bool:
    """Verify no plaintext non-null sensitive columns remain in tools, runs, or events."""
    with connect() as con:
        for row in con.execute("SELECT manifest FROM tools"):
            if row["manifest"] is not None and not str(row["manifest"]).startswith(_ENC_PREFIX):
                return False
        for row in con.execute("SELECT args, result, error FROM runs"):
            for val in (row["args"], row["result"], row["error"]):
                if val is not None and not str(val).startswith(_ENC_PREFIX):
                    return False
        for row in con.execute("SELECT target FROM events"):
            if row["target"] is not None and not str(row["target"]).startswith(_ENC_PREFIX):
                return False
    return True


def save_tool(path, manifest):
    safe_manifest = redact.redact_value(manifest, redact_keys=True)
    enc_manifest = _encrypt_text(json.dumps(safe_manifest))
    with connect() as con:
        con.execute("INSERT INTO tools (path, manifest) VALUES (?, ?) "
                    "ON CONFLICT(path) DO UPDATE SET manifest = excluded.manifest",
                    (path, enc_manifest))
        return con.execute("SELECT id FROM tools WHERE path = ?", (path,)).fetchone()["id"]


def get_tool(tool_id):
    with connect() as con:
        row = con.execute("SELECT * FROM tools WHERE id = ?", (tool_id,)).fetchone()
    if not row:
        return None
    raw_man = _decrypt_text(row["manifest"])
    return dict(row, manifest=json.loads(raw_man) if raw_man else {})


def save_run(tool_id, args, report):
    safe_args = redact.redact_value(args, redact_keys=True)
    safe_result = redact.redact_value(report.get("result"), redact_keys=True)
    safe_error = redact.redact_text(str(report["error"])) if report.get("error") else None
    enc_args = _encrypt_text(json.dumps(safe_args))
    enc_result = _encrypt_text(json.dumps(safe_result))
    enc_error = _encrypt_text(safe_error)
    with connect() as con:
        run_id = con.execute(
            "INSERT INTO runs (tool_id, created, args, result, error) VALUES (?, ?, ?, ?, ?)",
            (tool_id, datetime.now().isoformat(), enc_args, enc_result, enc_error)).lastrowid
        con.executemany(
            "INSERT INTO events (run_id, time, event, target, decoy, mode, blocked) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(run_id, e["time"], e["event"], _encrypt_text(redact.redact_text(str(e["target"]))),
              e["decoy"], e.get("mode"), e.get("blocked", False))
             for e in report.get("events", [])])
    return run_id


def _run_dict(row):
    d = dict(row)
    raw_args = _decrypt_text(d.get("args"))
    raw_res = _decrypt_text(d.get("result"))
    raw_err = _decrypt_text(d.get("error"))
    try:
        d["args"] = json.loads(raw_args) if raw_args is not None else {}
    except Exception:
        d["args"] = {}
    try:
        d["result"] = json.loads(raw_res) if raw_res is not None else None
    except Exception:
        d["result"] = raw_res
    d["error"] = raw_err
    return d


def list_runs(limit=200):
    with connect() as con:
        return [_run_dict(r) for r in con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (int(limit),))]


def get_run(run_id):
    with connect() as con:
        row = con.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    return _run_dict(row) if row else None


def get_events(run_id):
    with connect() as con:
        rows = con.execute("SELECT time, event, target, decoy, mode, blocked FROM events "
                           "WHERE run_id = ? ORDER BY id", (run_id,))
        return [
            dict(r, target=_decrypt_text(r["target"]), decoy=bool(r["decoy"]), blocked=bool(r["blocked"]))
            for r in rows
        ]
