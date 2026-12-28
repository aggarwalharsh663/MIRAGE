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

_DEFAULT_CONFIG_DB_PATH = DB_PATH


def _active_db_path() -> Path:
    if DB_PATH != _DEFAULT_CONFIG_DB_PATH:
        return DB_PATH
    env_db = os.getenv("MIRAGE_DB_PATH", "").strip()
    if env_db:
        from core import secrets_store
        return secrets_store.validate_db_path(env_db)
    return DB_PATH

_DB_KEY_LOCK = threading.Lock()
_CACHED_DB_KEY: bytes | None = None
_CACHED_DB_KEY_PATH: str = ""
_ENC_V1_PREFIX = "enc:v1:"
_ENC_PREFIX = "enc:v2:"


class DatabaseCryptoError(RuntimeError):
    """Raised when database encryption or authentication fails (fail-closed)."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS tools (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    manifest TEXT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    UNIQUE(path, tenant_id)
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, tool_id INTEGER REFERENCES tools(id),
    created TEXT, args TEXT, result TEXT, error TEXT, tenant_id TEXT NOT NULL DEFAULT 'default');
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
    global _CACHED_DB_KEY, _CACHED_DB_KEY_PATH
    env_db_key = os.getenv("MIRAGE_DB_KEY", "")
    if env_db_key:
        return hashlib.sha256(env_db_key.encode("utf-8")).digest()
    env_key_file = os.getenv("MIRAGE_DB_KEY_FILE", "").strip()
    if not env_key_file:
        env_sess = os.getenv("MIRAGE_SESSION_SECRET", "")
        if env_sess:
            return hashlib.sha256(env_sess.encode("utf-8")).digest()
    with _DB_KEY_LOCK:
        from core import secrets_store
        key_path = _db_key_path()
        kp_str = str(key_path)
        if _CACHED_DB_KEY is not None and (not _CACHED_DB_KEY_PATH or _CACHED_DB_KEY_PATH == kp_str):
            return _CACHED_DB_KEY
        secrets_store.ensure_private_dir(key_path.parent)
        secrets_store.validate_secret_file(key_path)
        dbp = _active_db_path()
        if not key_path.exists() and dbp.is_file() and dbp.stat().st_size > 0:
            try:
                probe = sqlite3.connect(dbp, timeout=2)
                has_enc = (
                    probe.execute(
                        "SELECT 1 FROM runs WHERE args LIKE 'enc:v1:%' OR result LIKE 'enc:v1:%' OR error LIKE 'enc:v1:%' "
                        "OR args LIKE 'enc:v2:%' OR result LIKE 'enc:v2:%' OR error LIKE 'enc:v2:%' LIMIT 1"
                    ).fetchone()
                    or probe.execute(
                        "SELECT 1 FROM tools WHERE manifest LIKE 'enc:v1:%' OR manifest LIKE 'enc:v2:%' LIMIT 1"
                    ).fetchone()
                    or probe.execute(
                        "SELECT 1 FROM events WHERE target LIKE 'enc:v1:%' OR target LIKE 'enc:v2:%' LIMIT 1"
                    ).fetchone()
                )
                probe.close()
                if has_enc:
                    raise DatabaseCryptoError("database encryption key missing for existing encrypted database")
            except sqlite3.Error:
                pass
        try:
            _CACHED_DB_KEY = secrets_store.load_or_create_hex_key(key_path, min_bytes=32)
            _CACHED_DB_KEY_PATH = kp_str
            return _CACHED_DB_KEY
        except Exception as exc:
            raise DatabaseCryptoError(str(exc)) from exc


def _aad(table: str, record_id: int | str, field: str) -> bytes:
    return f"mirage:db:v2:{table}:{record_id}:{field}".encode("utf-8")


def _encrypt_text(plaintext: str | None, *, table: str, record_id: int | str, field: str) -> str | None:
    if plaintext is None:
        return None
    try:
        nonce = secrets.token_bytes(12)
        ct = AESGCM(_db_key()).encrypt(nonce, plaintext.encode("utf-8"), _aad(table, record_id, field))
        return _ENC_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    except Exception as exc:
        raise DatabaseCryptoError(f"database encryption failed: {type(exc).__name__}") from exc


def _decrypt_legacy_v1(stored: str) -> str:
    try:
        blob = base64.urlsafe_b64decode(stored[len(_ENC_V1_PREFIX):].encode("ascii"))
        if len(blob) < 28:
            raise ValueError("truncated ciphertext")
        nonce, ct = blob[:12], blob[12:]
        return AESGCM(_db_key()).decrypt(nonce, ct, None).decode("utf-8")
    except Exception as exc:
        raise DatabaseCryptoError(f"legacy v1 decryption failed: {type(exc).__name__}") from exc


def _decrypt_text(stored: str | None, *, table: str, record_id: int | str, field: str) -> str | None:
    if stored is None:
        return None
    if not isinstance(stored, str) or not stored.startswith(_ENC_PREFIX):
        raise DatabaseCryptoError(f"invalid or unencrypted envelope for {table}.{field}")
    try:
        blob = base64.urlsafe_b64decode(stored[len(_ENC_PREFIX):].encode("ascii"))
        if len(blob) < 28:
            raise ValueError("truncated ciphertext")
        nonce, ct = blob[:12], blob[12:]
        return AESGCM(_db_key()).decrypt(nonce, ct, _aad(table, record_id, field)).decode("utf-8")
    except Exception as exc:
        raise DatabaseCryptoError(f"database decryption failed for {table}.{field}: {type(exc).__name__}") from exc


def _harden_db_permissions(dbp: Path) -> None:
    s = str(dbp)
    for sidecar in (s, f"{s}-wal", f"{s}-shm", f"{s}-journal", f"{s}.bak", f"{s}.tmp"):
        sp = Path(sidecar)
        if sp.exists():
            try:
                os.chmod(sp, 0o600)
            except OSError:
                pass


def _strip_sql_literals_and_comments(ddl: str) -> str:
    """Remove SQL comments, string literals, and quoted identifiers so keyword checks avoid false positives."""
    import re as _re
    return _re.sub(
        r"--[^\n]*|/\*[\s\S]*?\*/|'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`|\[[^\]]*\]",
        " ",
        ddl,
    )


def _has_real_check_constraint(ddl: str) -> bool:
    """Detect real CHECK(...) constraints while ignoring SQL string literals, quoted identifiers, and comments."""
    import re as _re
    return bool(_re.search(r"\bCHECK\s*\(", _strip_sql_literals_and_comments(ddl), _re.I))


def _has_real_collate_clause(ddl: str) -> bool:
    """Detect real COLLATE <name> clauses (unquoted or quoted) while ignoring string literals and comments."""
    import re as _re
    token_re = _re.compile(
        r"""
        (?P<skip>--[^\n]*|/\*[\s\S]*?\*/|'(?:''|[^'])*')
        | (?P<qident>"(?:\"\"|[^"])*"|`(?:``|[^`])*`|\[[^\]]*\])
        | (?P<word>[A-Za-z_][A-Za-z0-9_]*)
        """,
        _re.X,
    )
    prev_was_collate = False
    for m in token_re.finditer(ddl):
        if m.group("skip") is not None:
            continue
        if prev_was_collate:
            return True
        word = m.group("word")
        prev_was_collate = bool(word and word.upper() == "COLLATE")
    return False


_MIGRATION_RECOVERY_HINT = (
    " Original database was NOT modified. Back up the DB file, migrate the `tools` table manually "
    "to replace global UNIQUE(path) with UNIQUE(path, tenant_id), or point MIRAGE_DB_PATH to a new file."
)


def _migrate_tools_unique_constraint(con: sqlite3.Connection) -> None:
    """Rebuild legacy tools table if it still enforces global UNIQUE(path) instead of UNIQUE(path, tenant_id).

    Uses a unique temporary table name (never drops any user table named ``tools_new``),
    skips explicit unique indexes on exactly ``(path)``, preserves extra legacy columns
    including NOT NULL, DEFAULT, and ``origin='u'`` UNIQUE constraints, recreates
    non-conflicting indexes/triggers, and refuses unsupported constraints (CHECK,
    GENERATED, FOREIGN KEY, COLLATE) atomically before modifying the database.
    """
    skip_index_names: set[str] = set()
    extra_unique_constraints: list[str] = []
    has_single_path_unique = False
    for idx in con.execute("PRAGMA index_list(tools)").fetchall():
        if not idx["unique"]:
            continue
        safe_idx_name = str(idx["name"]).replace("'", "''")
        cols = [c["name"] for c in con.execute(f"PRAGMA index_info('{safe_idx_name}')").fetchall()]
        if cols == ["path"]:
            has_single_path_unique = True
            skip_index_names.add(str(idx["name"]))
        elif idx["origin"] == "u" and cols and cols != ["path", "tenant_id"]:
            quoted = ", ".join(f'"{c}"' for c in cols)
            extra_unique_constraints.append(f"UNIQUE({quoted})")
    if not has_single_path_unique:
        return
    tbl_sql_row = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'"
    ).fetchone()
    tbl_sql = (tbl_sql_row["sql"] or "") if tbl_sql_row else ""
    if _has_real_check_constraint(tbl_sql):
        raise RuntimeError(
            "Refusing tools migration: legacy table contains CHECK constraint(s) that cannot be safely reconstructed."
            + _MIGRATION_RECOVERY_HINT
        )
    if _has_real_collate_clause(tbl_sql):
        raise RuntimeError(
            "Refusing tools migration: legacy table contains COLLATE clause(s) that cannot be safely reconstructed."
            + _MIGRATION_RECOVERY_HINT
        )
    xinfo = con.execute("PRAGMA table_xinfo(tools)").fetchall()
    if any(col["hidden"] in (2, 3) for col in xinfo):
        raise RuntimeError(
            "Refusing tools migration: legacy table contains GENERATED column(s) that cannot be safely reconstructed."
            + _MIGRATION_RECOVERY_HINT
        )
    if con.execute("PRAGMA foreign_key_list(tools)").fetchall():
        raise RuntimeError(
            "Refusing tools migration: legacy table contains FOREIGN KEY constraint(s) that cannot be safely reconstructed."
            + _MIGRATION_RECOVERY_HINT
        )
    table_info = con.execute("PRAGMA table_info(tools)").fetchall()
    extra_defs: list[str] = []
    extra_cols: list[str] = []
    for col in table_info:
        cname = col["name"]
        if cname in ("id", "path", "manifest", "tenant_id"):
            continue
        ctype = col["type"] or "TEXT"
        parts = [f'"{cname}" {ctype}']
        if col["notnull"]:
            parts.append("NOT NULL")
        if col["dflt_value"] is not None:
            parts.append(f"DEFAULT {col['dflt_value']}")
        extra_defs.append(" ".join(parts))
        extra_cols.append(f'"{cname}"')
    saved_indexes = [
        row["sql"]
        for row in con.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='tools' AND sql IS NOT NULL"
        ).fetchall()
        if str(row["name"]) not in skip_index_names
    ]
    saved_triggers = [
        row["sql"]
        for row in con.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND tbl_name='tools' AND sql IS NOT NULL"
        ).fetchall()
    ]
    tmp_name = f"_mirage_tools_mig_{secrets.token_hex(8)}"
    extra_ddl = (", " + ", ".join(extra_defs)) if extra_defs else ""
    extra_unique_ddl = (", " + ", ".join(extra_unique_constraints)) if extra_unique_constraints else ""
    extra_col_sql = (", " + ", ".join(extra_cols)) if extra_cols else ""
    con.execute("PRAGMA foreign_keys = OFF")
    try:
        con.execute("BEGIN IMMEDIATE")
        before_count = con.execute("SELECT COUNT(*) FROM tools").fetchone()[0]
        con.execute(
            f"""CREATE TABLE "{tmp_name}" (
                id INTEGER PRIMARY KEY,
                path TEXT NOT NULL,
                manifest TEXT,
                tenant_id TEXT NOT NULL DEFAULT 'default'{extra_ddl},
                UNIQUE(path, tenant_id){extra_unique_ddl}
            )"""
        )
        con.execute(
            f'INSERT INTO "{tmp_name}" (id, path, manifest, tenant_id{extra_col_sql}) '
            f"SELECT id, path, manifest, COALESCE(tenant_id, 'default'){extra_col_sql} FROM tools"
        )
        after_count = con.execute(f'SELECT COUNT(*) FROM "{tmp_name}"').fetchone()[0]
        if after_count != before_count:
            raise RuntimeError(f"tools migration row count mismatch: before={before_count} after={after_count}")
        con.execute("DROP TABLE tools")
        con.execute(f'ALTER TABLE "{tmp_name}" RENAME TO tools')
        for idx_sql in saved_indexes:
            con.execute(idx_sql)
        for trg_sql in saved_triggers:
            con.execute(trg_sql)
        con.execute("COMMIT")
    except Exception:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        con.execute("PRAGMA foreign_keys = ON")


@contextmanager
def connect():
    dbp = _active_db_path()
    dbp.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(dbp, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        _harden_db_permissions(dbp)
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA busy_timeout = 10000")
        con.execute("PRAGMA journal_mode = WAL")
        con.executescript(SCHEMA)
        if "blocked" not in [c["name"] for c in con.execute("PRAGMA table_info(events)")]:
            con.execute("ALTER TABLE events ADD COLUMN blocked INTEGER DEFAULT 0")  # older database
        if "tenant_id" not in [c["name"] for c in con.execute("PRAGMA table_info(tools)")]:
            con.execute("ALTER TABLE tools ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
        if "tenant_id" not in [c["name"] for c in con.execute("PRAGMA table_info(runs)")]:
            con.execute("ALTER TABLE runs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
        _migrate_tools_unique_constraint(con)
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
    finally:
        con.close()
        _harden_db_permissions(dbp)


def _migrate_field(raw_val: str | None, *, table: str, record_id: int | str, field: str, is_json: bool = False) -> tuple[str | None, bool]:
    """Return (v2_ciphertext, changed) for a legacy plaintext or enc:v1: field."""
    if raw_val is None:
        return None, False
    s = str(raw_val)
    if s.startswith(_ENC_PREFIX):
        return s, False
    if s.startswith(_ENC_V1_PREFIX):
        plain = _decrypt_legacy_v1(s)
    else:
        plain = s
    if is_json:
        try:
            clean = json.dumps(redact.redact_value(json.loads(plain), redact_keys=True))
        except Exception:
            clean = redact.redact_text(plain)
    else:
        clean = redact.redact_text(plain)
    return _encrypt_text(clean, table=table, record_id=record_id, field=field), True


def migrate_plaintext_records() -> dict[str, int | bool]:
    """Idempotently redact and encrypt any legacy plaintext or v1 rows in tools/runs/events, then truncate WAL."""
    migrated_runs = 0
    migrated_events = 0
    migrated_tools = 0
    with connect() as con:
        tool_rows = con.execute("SELECT id, manifest FROM tools").fetchall()
        for trow in tool_rows:
            enc_man, changed = _migrate_field(
                trow["manifest"], table="tools", record_id=trow["id"], field="manifest", is_json=True
            )
            if changed:
                con.execute("UPDATE tools SET manifest = ? WHERE id = ?", (enc_man, trow["id"]))
                migrated_tools += 1

        rows = con.execute("SELECT id, args, result, error FROM runs").fetchall()
        for row in rows:
            enc_args, ch_a = _migrate_field(row["args"], table="runs", record_id=row["id"], field="args", is_json=True)
            enc_res, ch_r = _migrate_field(row["result"], table="runs", record_id=row["id"], field="result", is_json=True)
            enc_err, ch_e = _migrate_field(row["error"], table="runs", record_id=row["id"], field="error", is_json=False)
            if ch_a or ch_r or ch_e:
                con.execute(
                    "UPDATE runs SET args = ?, result = ?, error = ? WHERE id = ?",
                    (enc_args, enc_res, enc_err, row["id"]),
                )
                migrated_runs += 1

        ev_rows = con.execute("SELECT id, target FROM events").fetchall()
        for erow in ev_rows:
            enc_tgt, changed = _migrate_field(
                erow["target"], table="events", record_id=erow["id"], field="target", is_json=False
            )
            if changed:
                con.execute("UPDATE events SET target = ? WHERE id = ?", (enc_tgt, erow["id"]))
                migrated_events += 1
    # Checkpoint WAL so old plaintext frames are flushed/truncated from the WAL file.
    dbp = _active_db_path()
    con2 = sqlite3.connect(dbp, timeout=10)
    try:
        con2.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con2.close()
        _harden_db_permissions(dbp)
    verified = verify_db_encryption()
    return {
        "migrated_runs": migrated_runs,
        "migrated_events": migrated_events,
        "migrated_tools": migrated_tools,
        "verified": verified,
    }


def verify_db_encryption() -> bool:
    """Verify all sensitive columns in tools, runs, and events use valid authenticated enc:v2: envelopes."""
    with connect() as con:
        for row in con.execute("SELECT id, manifest FROM tools"):
            if row["manifest"] is not None:
                try:
                    _decrypt_text(row["manifest"], table="tools", record_id=row["id"], field="manifest")
                except DatabaseCryptoError:
                    return False
        for row in con.execute("SELECT id, args, result, error FROM runs"):
            for field_name in ("args", "result", "error"):
                val = row[field_name]
                if val is not None:
                    try:
                        _decrypt_text(val, table="runs", record_id=row["id"], field=field_name)
                    except DatabaseCryptoError:
                        return False
        for row in con.execute("SELECT id, target FROM events"):
            if row["target"] is not None:
                try:
                    _decrypt_text(row["target"], table="events", record_id=row["id"], field="target")
                except DatabaseCryptoError:
                    return False
    return True


def save_tool(path, manifest, tenant_id: str | None = None):
    safe_manifest = redact.redact_value(manifest, redact_keys=True)
    man_json = json.dumps(safe_manifest)
    eff_tenant = (tenant_id or "default").strip() or "default"
    with connect() as con:
        existing = con.execute(
            "SELECT id FROM tools WHERE path = ? AND tenant_id = ?",
            (path, eff_tenant),
        ).fetchone()
        if existing:
            tool_id = existing["id"]
        else:
            tool_id = con.execute(
                "INSERT INTO tools (path, manifest, tenant_id) VALUES (?, NULL, ?)",
                (path, eff_tenant),
            ).lastrowid
        enc_manifest = _encrypt_text(man_json, table="tools", record_id=tool_id, field="manifest")
        con.execute("UPDATE tools SET manifest = ? WHERE id = ?", (enc_manifest, tool_id))
        return tool_id


def get_tool(tool_id, tenant_id: str | None = None):
    with connect() as con:
        if tenant_id is not None:
            row = con.execute("SELECT * FROM tools WHERE id = ? AND tenant_id = ?", (tool_id, tenant_id)).fetchone()
        else:
            row = con.execute("SELECT * FROM tools WHERE id = ?", (tool_id,)).fetchone()
    if not row:
        return None
    raw_man = _decrypt_text(row["manifest"], table="tools", record_id=row["id"], field="manifest")
    return dict(row, manifest=json.loads(raw_man) if raw_man else {})


def save_run(tool_id, args, report, tenant_id: str | None = None):
    safe_args = redact.redact_value(args, redact_keys=True)
    safe_result = redact.redact_value(report.get("result"), redact_keys=True)
    safe_error = redact.redact_text(str(report["error"])) if report.get("error") else None
    eff_tenant = (tenant_id or "default").strip() or "default"
    with connect() as con:
        tool_row = con.execute("SELECT tenant_id FROM tools WHERE id = ?", (tool_id,)).fetchone()
        if not tool_row:
            raise LookupError(f"Unknown tool_id: {tool_id}")
        if tool_row["tenant_id"] != eff_tenant:
            raise PermissionError(f"tool_id {tool_id} is owned by a different tenant")
        run_id = con.execute(
            "INSERT INTO runs (tool_id, created, args, result, error, tenant_id) VALUES (?, ?, NULL, NULL, NULL, ?)",
            (tool_id, datetime.now().isoformat(), eff_tenant),
        ).lastrowid
        enc_args = _encrypt_text(json.dumps(safe_args), table="runs", record_id=run_id, field="args")
        enc_result = _encrypt_text(json.dumps(safe_result), table="runs", record_id=run_id, field="result")
        enc_error = _encrypt_text(safe_error, table="runs", record_id=run_id, field="error")
        con.execute(
            "UPDATE runs SET args = ?, result = ?, error = ? WHERE id = ?",
            (enc_args, enc_result, enc_error, run_id),
        )
        for e in report.get("events", []):
            ev_id = con.execute(
                "INSERT INTO events (run_id, time, event, target, decoy, mode, blocked) VALUES (?, ?, ?, NULL, ?, ?, ?)",
                (run_id, e["time"], e["event"], e["decoy"], e.get("mode"), e.get("blocked", False)),
            ).lastrowid
            enc_tgt = _encrypt_text(redact.redact_text(str(e["target"])), table="events", record_id=ev_id, field="target")
            con.execute("UPDATE events SET target = ? WHERE id = ?", (enc_tgt, ev_id))
    return run_id


def _run_dict(row):
    d = dict(row)
    run_id = d["id"]
    raw_args = _decrypt_text(d.get("args"), table="runs", record_id=run_id, field="args")
    raw_res = _decrypt_text(d.get("result"), table="runs", record_id=run_id, field="result")
    raw_err = _decrypt_text(d.get("error"), table="runs", record_id=run_id, field="error")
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


def list_runs(limit=200, tenant_id: str | None = None):
    with connect() as con:
        if tenant_id is not None:
            rows = con.execute(
                "SELECT * FROM runs WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                (tenant_id, int(limit)),
            )
        else:
            rows = con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (int(limit),))
        return [_run_dict(r) for r in rows]


def get_run(run_id, tenant_id: str | None = None):
    with connect() as con:
        if tenant_id is not None:
            row = con.execute(
                "SELECT * FROM runs WHERE id = ? AND tenant_id = ?",
                (run_id, tenant_id),
            ).fetchone()
        else:
            row = con.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    return _run_dict(row) if row else None


def get_events(run_id, tenant_id: str | None = None):
    with connect() as con:
        if tenant_id is not None:
            owned = con.execute(
                "SELECT 1 FROM runs WHERE id = ? AND tenant_id = ?",
                (run_id, tenant_id),
            ).fetchone()
            if not owned:
                return []
        rows = con.execute(
            "SELECT id, time, event, target, decoy, mode, blocked FROM events WHERE run_id = ? ORDER BY id",
            (run_id,),
        )
        out = []
        for r in rows:
            dec_tgt = _decrypt_text(r["target"], table="events", record_id=r["id"], field="target")
            out.append({
                "time": r["time"],
                "event": r["event"],
                "target": dec_tgt,
                "decoy": bool(r["decoy"]),
                "mode": r["mode"],
                "blocked": bool(r["blocked"]),
            })
        return out
