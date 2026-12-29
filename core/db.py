"""SQLite storage for submitted tools, runs and events with redaction and AEAD at rest."""
import base64
import hashlib
import json
import os
import re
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
_CACHED_DB_KEY_STAMP: tuple[int, int] | None = None
_ENC_V1_PREFIX = "enc:v1:"
_ENC_PREFIX = "enc:v2:"
MAX_MANIFEST_CHARS = 64 * 1024
MAX_FIELD_CHARS = 1024 * 1024
MAX_EVENTS_PER_RUN = 10000
MAX_LIST_LIMIT = 200
_TENANT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def _deployment_profile() -> str:
    raw = os.getenv("MIRAGE_DEPLOYMENT_PROFILE", "").strip().lower()
    if not raw:
        return "local"
    if raw in ("local", "multi-tenant", "external"):
        return raw
    raise PermissionError(f"Invalid MIRAGE_DEPLOYMENT_PROFILE value: {raw!r}")


def _resolve_tenant(tenant_id: str | None, *, write: bool = False) -> str | None:
    """Resolve/validate a tenant, failing closed outside the local profile.

    ``tenant_id=None`` means the shared local 'default' tenant and is only
    allowed in the local profile; in strict profiles it must never silently
    widen to "any tenant" (reads) or the reserved 'default' tenant (writes).
    Reads are therefore always tenant-filtered, including locally.
    """
    profile = _deployment_profile()
    if tenant_id is None:
        if profile != "local":
            raise PermissionError(
                "explicit tenant_id is required in multi-tenant/external profiles"
            )
        return "default"
    if not isinstance(tenant_id, str) or tenant_id != tenant_id.strip() or not tenant_id:
        raise PermissionError("invalid tenant_id")
    if tenant_id.lower() == "default":
        if profile != "local":
            raise PermissionError("reserved tenant_id 'default' is not allowed in strict profiles")
        return "default"
    if not _TENANT_RE.match(tenant_id):
        raise PermissionError("invalid tenant_id")
    lowered = tenant_id.lower()
    # 'h-'/'s-' are reserved for derived identities (api.security); only the
    # exact derived shape may be stored, never a look-alike explicit tenant.
    if lowered.startswith(("h-", "s-")) and not re.fullmatch(r"[hs]-[0-9a-f]{32}", lowered):
        raise PermissionError("reserved tenant_id prefix")
    # Canonical lowercase, matching api.security.validate_tenant_id /
    # principal_tenant: 'Acme' and 'acme' are one tenant, not two.
    return lowered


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


def _derive_env_key(material: str, *, legacy: bool = False) -> bytes:
    """Derive the DB key from env material with domain separation.

    Legacy rows were encrypted with a bare sha256(material) — the same digest
    used as the session signing key when MIRAGE_SESSION_SECRET doubled as the
    DB key. New encryptions use a domain-separated derivation; decryption
    still tries the legacy key so existing databases keep working and are
    re-encrypted by migrate_plaintext_records().
    """
    if legacy:
        return hashlib.sha256(material.encode("utf-8")).digest()
    return hashlib.sha256(b"mirage:db-key:v2:" + material.encode("utf-8")).digest()


def _env_key_material() -> str | None:
    """Explicit MIRAGE_DB_KEY material only.

    MIRAGE_SESSION_SECRET must never double as the DB key for new writes:
    compromising the session-signing secret would otherwise decrypt the DB.
    It is retained below as decrypt-only legacy material so databases written
    by older versions can be read once and re-encrypted by
    migrate_plaintext_records() under the real DB key.
    """
    env_db_key = os.getenv("MIRAGE_DB_KEY", "")
    if env_db_key:
        min_len = 32 if _deployment_profile() != "local" else 16
        if len(env_db_key) < min_len:
            raise DatabaseCryptoError(
                f"MIRAGE_DB_KEY must be at least {min_len} characters"
            )
        sess = os.getenv("MIRAGE_SESSION_SECRET", "")
        if sess and hmac_compare(sess, env_db_key):
            raise DatabaseCryptoError("MIRAGE_DB_KEY must differ from MIRAGE_SESSION_SECRET")
        return env_db_key
    return None


def hmac_compare(a: str, b: str) -> bool:
    import hmac as _hmac
    return _hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _legacy_session_material() -> str | None:
    env_sess = os.getenv("MIRAGE_SESSION_SECRET", "")
    if len(env_sess) < 16:
        return None
    if env_sess == os.getenv("MIRAGE_DB_KEY", ""):
        return None
    return env_sess


def _db_keys() -> list[bytes]:
    """Primary DB key first, then decrypt-only legacy keys."""
    material = _env_key_material()
    if material is not None:
        return [_derive_env_key(material), _derive_env_key(material, legacy=True)]
    keys = [_db_key()]
    legacy = _legacy_session_material()
    if legacy is not None:
        # Older versions derived the DB key from the session secret (both the
        # domain-separated and bare-sha256 forms).  Decrypt-only: _encrypt_text
        # always uses _db_key(), and migration re-encrypts these rows.
        keys += [_derive_env_key(legacy), _derive_env_key(legacy, legacy=True)]
    return keys


def _db_key() -> bytes:
    global _CACHED_DB_KEY, _CACHED_DB_KEY_PATH, _CACHED_DB_KEY_STAMP
    material = _env_key_material()
    if material is not None:
        return _derive_env_key(material)
    with _DB_KEY_LOCK:
        from core import secrets_store
        key_path = _db_key_path()
        kp_str = str(key_path)
        try:
            _st = key_path.stat()
            stamp = (_st.st_mtime_ns, _st.st_size)
        except OSError:
            stamp = None
        if (
            _CACHED_DB_KEY is not None
            and _CACHED_DB_KEY_PATH == kp_str
            and stamp is not None
            and _CACHED_DB_KEY_STAMP == stamp
        ):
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
                if has_enc and not (
                    _legacy_session_material() is not None
                    and not os.getenv("MIRAGE_DB_KEY_FILE", "").strip()
                ):
                    raise DatabaseCryptoError("database encryption key missing for existing encrypted database")
            except sqlite3.Error:
                pass
        try:
            _CACHED_DB_KEY = secrets_store.load_or_create_hex_key(key_path, min_bytes=32)
            _CACHED_DB_KEY_PATH = kp_str
            try:
                _st2 = key_path.stat()
                _CACHED_DB_KEY_STAMP = (_st2.st_mtime_ns, _st2.st_size)
            except OSError:
                _CACHED_DB_KEY_STAMP = None
            return _CACHED_DB_KEY
        except Exception as exc:
            raise DatabaseCryptoError(str(exc)) from exc


def _aad(table: str, record_id: int | str, field: str,
         tenant_id: str | None = None, context: str = "") -> bytes:
    """AEAD additional data binding ciphertext to table/record/field AND to
    the plaintext metadata columns (tenant, path/tool, timestamps, event
    kind).  Swapping a ciphertext to another tenant's row, or editing the
    tenant_id/path metadata in place, now fails authentication instead of
    silently re-homing the plaintext.  ``tenant_id=None`` reproduces the
    legacy (pre-binding) AAD for decrypt-only fallback during migration."""
    if tenant_id is None:
        return f"mirage:db:v2:{table}:{record_id}:{field}".encode("utf-8")
    return (
        f"mirage:db:v3:{table}:{record_id}:{field}:bind={_bind_hash(tenant_id, context)}"
    ).encode("utf-8")


def _bind_hash(tenant_id: str, context: str) -> str:
    return hashlib.sha256(
        f"mirage:db-bind:v1:\x00{tenant_id}\x00{context}".encode("utf-8")
    ).hexdigest()[:32]


def _tool_ctx(path) -> str:
    return f"path={path}"


def _run_ctx(tool_id, created) -> str:
    return f"tool={tool_id}:created={created}"


def _event_ctx(run_id, time_v, event_v, mode_v, decoy_v, blocked_v) -> str:
    return (
        f"run={run_id}:time={time_v}:event={event_v}:mode={mode_v}"
        f":decoy={int(bool(decoy_v))}:blocked={int(bool(blocked_v))}"
    )


def _encrypt_text(plaintext: str | None, *, table: str, record_id: int | str, field: str,
                  tenant_id: str = "default", context: str = "") -> str | None:
    if plaintext is None:
        return None
    if len(plaintext) > MAX_FIELD_CHARS:
        raise DatabaseCryptoError(f"field {table}.{field} exceeds size limit")
    try:
        nonce = secrets.token_bytes(12)
        ct = AESGCM(_db_key()).encrypt(
            nonce, plaintext.encode("utf-8"),
            _aad(table, record_id, field, tenant_id, context),
        )
        # Envelope carries the bind hash so decryptors that know the expected
        # tenant/context can verify it, and bare decryptors can still
        # authenticate the ciphertext (record/field remain in the AAD).
        return (
            _ENC_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")
            + "." + _bind_hash(tenant_id, context)
        )
    except Exception as exc:
        raise DatabaseCryptoError(f"database encryption failed: {type(exc).__name__}") from exc


def _decrypt_legacy_v1(stored: str) -> str:
    try:
        blob = base64.urlsafe_b64decode(stored[len(_ENC_V1_PREFIX):].encode("ascii"))
        if len(blob) < 28:
            raise ValueError("truncated ciphertext")
        nonce, ct = blob[:12], blob[12:]
        last_exc: Exception | None = None
        for key in _db_keys():
            try:
                return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")
            except Exception as exc:  # try legacy-derived key next
                last_exc = exc
        raise last_exc or ValueError("no DB key")
    except DatabaseCryptoError:
        raise
    except Exception as exc:
        raise DatabaseCryptoError(f"legacy v1 decryption failed: {type(exc).__name__}") from exc


def _decrypt_text(stored: str | None, *, table: str, record_id: int | str, field: str,
                  tenant_id: str | None = None, context: str | None = None,
                  _primary_only: bool = False) -> str | None:
    if stored is None:
        return None
    if not isinstance(stored, str) or not stored.startswith(_ENC_PREFIX):
        raise DatabaseCryptoError(f"invalid or unencrypted envelope for {table}.{field}")
    if len(stored) > MAX_FIELD_CHARS * 2:
        raise DatabaseCryptoError(f"stored field {table}.{field} exceeds size limit")
    try:
        payload = stored[len(_ENC_PREFIX):]
        envelope_bind = None
        if "." in payload:
            payload, envelope_bind = payload.rsplit(".", 1)
            if len(envelope_bind) != 32 or any(c not in "0123456789abcdef" for c in envelope_bind):
                raise ValueError("invalid bind hash")
        blob = base64.urlsafe_b64decode(payload.encode("ascii"))
        if len(blob) < 28:
            raise ValueError("truncated ciphertext")
        nonce, ct = blob[:12], blob[12:]
        keys = _db_keys()[:1] if _primary_only else _db_keys()
        # Bound AAD first; legacy unbound AAD only as a decrypt fallback for
        # rows written before tenant binding (migration re-encrypts them).
        # With _primary_only (migration's "already current?" probe) the legacy
        # AAD must NOT count as current, or rows would never be re-bound.
        aads = []
        if tenant_id is not None:
            expected_bind = _bind_hash(tenant_id, context or "")
            if envelope_bind is not None and envelope_bind != expected_bind:
                raise DatabaseCryptoError(
                    f"database decryption failed for {table}.{field}: bind mismatch")
            aads.append(_aad(table, record_id, field, tenant_id, context or ""))
        elif envelope_bind is not None:
            aads.append(
                f"mirage:db:v3:{table}:{record_id}:{field}:bind={envelope_bind}".encode("utf-8"))
        if not _primary_only:
            aads.append(_aad(table, record_id, field))
        last_exc: Exception | None = None
        for key in keys:
            for aad in aads:
                try:
                    return AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8")
                except Exception as exc:
                    last_exc = exc
        raise last_exc or ValueError("no DB key")
    except DatabaseCryptoError:
        raise
    except Exception as exc:
        raise DatabaseCryptoError(f"database decryption failed for {table}.{field}: {type(exc).__name__}") from exc


def _check_db_sidecars(dbp: Path) -> None:
    """Refuse symlinked DB/sidecar files: SQLite would follow a planted
    -wal/-shm/-journal symlink and write outside the DB directory."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        sp = Path(f"{dbp}{suffix}")
        if sp.is_symlink():
            raise DatabaseCryptoError(f"refusing symlinked database file: {sp.name}")
        if sp.exists() and not sp.is_file():
            raise DatabaseCryptoError(f"refusing non-regular database file: {sp.name}")


def _harden_db_permissions(dbp: Path) -> None:
    s = str(dbp)
    for sidecar in (s, f"{s}-wal", f"{s}-shm", f"{s}-journal", f"{s}.bak", f"{s}.tmp"):
        sp = Path(sidecar)
        # Never chmod through a symlink (that would chmod the target).
        if sp.is_symlink() or not sp.is_file():
            continue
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
        # Expression indexes (index_xinfo cid=-2) and partial indexes cannot
        # be reconstructed faithfully, and a unique expression index such as
        # UNIQUE(lower(path)) would keep enforcing a global, cross-tenant
        # constraint after the rebuild.  Refuse atomically, like CHECK.
        xcols = con.execute(f"PRAGMA index_xinfo('{str(idx['name']).replace(chr(39), chr(39)*2)}')").fetchall()
        if idx["unique"] and (any(c["cid"] == -2 for c in xcols) or idx["partial"]):
            raise RuntimeError(
                "Refusing tools migration: legacy table contains expression/partial "
                "index(es) that cannot be safely reconstructed."
                + _MIGRATION_RECOVERY_HINT
            )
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
    # Caller (connect) holds BEGIN IMMEDIATE with foreign_keys OFF, so the
    # checks above and this rebuild are atomic against concurrent processes.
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


@contextmanager
def connect():
    dbp = _active_db_path()
    _check_db_sidecars(dbp)
    dbp.parent.mkdir(parents=True, exist_ok=True)
    _check_db_sidecars(dbp)
    con = sqlite3.connect(dbp, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        _harden_db_permissions(dbp)
        con.execute("PRAGMA busy_timeout = 10000")
        _check_db_sidecars(dbp)
        con.execute("PRAGMA journal_mode = WAL")
        _check_db_sidecars(dbp)
        # Schema creation/migration in ONE immediate transaction (no
        # executescript, which implicitly commits): concurrent processes
        # cannot race ALTER TABLE / the tools-table rebuild, and a failure
        # leaves the original schema untouched. foreign_keys must be OFF
        # before BEGIN for the tools rebuild and is restored after COMMIT.
        con.execute("PRAGMA foreign_keys = OFF")
        con.execute("BEGIN IMMEDIATE")
        try:
            for stmt in SCHEMA.split(";"):
                if stmt.strip():
                    con.execute(stmt)
            if "blocked" not in [c["name"] for c in con.execute("PRAGMA table_info(events)")]:
                con.execute("ALTER TABLE events ADD COLUMN blocked INTEGER DEFAULT 0")
            if "tenant_id" not in [c["name"] for c in con.execute("PRAGMA table_info(tools)")]:
                con.execute("ALTER TABLE tools ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
            if "tenant_id" not in [c["name"] for c in con.execute("PRAGMA table_info(runs)")]:
                con.execute("ALTER TABLE runs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
            _migrate_tools_unique_constraint(con)
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    finally:
        con.close()
        _harden_db_permissions(dbp)


def _clean_migrated(plain: str, *, is_json: bool) -> str:
    if is_json:
        try:
            return json.dumps(redact.redact_value(json.loads(plain), redact_keys=True))
        except Exception:
            return redact.redact_text(plain)
    return redact.redact_text(plain)


def _migrate_field(raw_val: str | None, *, table: str, record_id: int | str, field: str,
                   tenant_id: str = "default", context: str = "",
                   is_json: bool = False) -> tuple[str | None, bool]:
    """Return (current ciphertext, changed), re-encrypting legacy plaintext,
    enc:v1:, legacy-key, and legacy-unbound-AAD fields under the primary key
    with tenant/metadata-bound AAD.  Plaintext is redacted on *every*
    re-encrypt path (a legacy-key row may predate write-time redaction)."""
    if raw_val is None:
        return None, False
    s = str(raw_val)
    if len(s) > MAX_FIELD_CHARS * 2:
        raise DatabaseCryptoError(f"stored field {table}.{field} exceeds size limit")
    if s.startswith(_ENC_PREFIX):
        try:
            _decrypt_text(s, table=table, record_id=record_id, field=field,
                          tenant_id=tenant_id, context=context, _primary_only=True)
            return s, False
        except DatabaseCryptoError:
            plain = _decrypt_text(s, table=table, record_id=record_id, field=field,
                                  tenant_id=tenant_id, context=context)
            clean = _clean_migrated(plain, is_json=is_json)
            return _encrypt_text(clean, table=table, record_id=record_id, field=field,
                                 tenant_id=tenant_id, context=context), True
    plain = _decrypt_legacy_v1(s) if s.startswith(_ENC_V1_PREFIX) else s
    clean = _clean_migrated(plain, is_json=is_json)
    return _encrypt_text(clean, table=table, record_id=record_id, field=field,
                         tenant_id=tenant_id, context=context), True

def migrate_plaintext_records() -> dict[str, int | bool]:
    """Idempotently redact and encrypt any legacy plaintext or v1 rows in tools/runs/events, then truncate WAL."""
    migrated_runs = 0
    migrated_events = 0
    migrated_tools = 0
    def _batches(con, sql):
        last_id = 0
        while True:
            rows = con.execute(sql, (last_id,)).fetchall()
            if not rows:
                return
            yield rows
            last_id = rows[-1]["id"]

    with connect() as con:
        for tool_rows in _batches(con, "SELECT id, path, manifest, tenant_id FROM tools WHERE id > ? ORDER BY id LIMIT 500"):
            for trow in tool_rows:
                enc_man, changed = _migrate_field(
                    trow["manifest"], table="tools", record_id=trow["id"], field="manifest",
                    tenant_id=trow["tenant_id"] or "default", context=_tool_ctx(trow["path"]),
                    is_json=True,
                )
                if changed:
                    con.execute("UPDATE tools SET manifest = ? WHERE id = ?", (enc_man, trow["id"]))
                    migrated_tools += 1

        for rows in _batches(con, "SELECT id, tool_id, created, args, result, error, tenant_id FROM runs WHERE id > ? ORDER BY id LIMIT 500"):
            for row in rows:
                _ctx = _run_ctx(row["tool_id"], row["created"])
                _ten = row["tenant_id"] or "default"
                enc_args, ch_a = _migrate_field(row["args"], table="runs", record_id=row["id"], field="args", tenant_id=_ten, context=_ctx, is_json=True)
                enc_res, ch_r = _migrate_field(row["result"], table="runs", record_id=row["id"], field="result", tenant_id=_ten, context=_ctx, is_json=True)
                enc_err, ch_e = _migrate_field(row["error"], table="runs", record_id=row["id"], field="error", tenant_id=_ten, context=_ctx, is_json=False)
                if ch_a or ch_r or ch_e:
                    con.execute(
                        "UPDATE runs SET args = ?, result = ?, error = ? WHERE id = ?",
                        (enc_args, enc_res, enc_err, row["id"]),
                    )
                    migrated_runs += 1

        for ev_rows in _batches(con, "SELECT e.id, e.run_id, e.time, e.event, e.target, e.decoy, e.mode, e.blocked, "
            "COALESCE(r.tenant_id, 'default') AS tenant_id FROM events e "
            "LEFT JOIN runs r ON r.id = e.run_id WHERE e.id > ? ORDER BY e.id LIMIT 500"):
            for erow in ev_rows:
                enc_tgt, changed = _migrate_field(
                    erow["target"], table="events", record_id=erow["id"], field="target",
                    tenant_id=erow["tenant_id"] or "default",
                    context=_event_ctx(erow["run_id"], erow["time"], erow["event"],
                                       erow["mode"], erow["decoy"], erow["blocked"]),
                    is_json=False,
                )
                if changed:
                    con.execute("UPDATE events SET target = ? WHERE id = ?", (enc_tgt, erow["id"]))
                    migrated_events += 1
    # Checkpoint WAL so old plaintext frames are flushed/truncated from the WAL file.
    dbp = _active_db_path()
    _check_db_sidecars(dbp)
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
    """Verify all sensitive columns use current primary-key, tenant-bound envelopes."""
    with connect() as con:
        for row in con.execute("SELECT id, path, manifest, tenant_id FROM tools"):
            if row["manifest"] is not None:
                try:
                    _decrypt_text(row["manifest"], table="tools", record_id=row["id"],
                                  field="manifest", tenant_id=row["tenant_id"] or "default",
                                  context=_tool_ctx(row["path"]), _primary_only=True)
                except DatabaseCryptoError:
                    return False
        for row in con.execute("SELECT id, tool_id, created, args, result, error, tenant_id FROM runs"):
            for field_name in ("args", "result", "error"):
                val = row[field_name]
                if val is not None:
                    try:
                        _decrypt_text(val, table="runs", record_id=row["id"], field=field_name,
                                      tenant_id=row["tenant_id"] or "default",
                                      context=_run_ctx(row["tool_id"], row["created"]),
                                      _primary_only=True)
                    except DatabaseCryptoError:
                        return False
        for row in con.execute(
            "SELECT e.id, e.run_id, e.time, e.event, e.target, e.decoy, e.mode, e.blocked, "
            "COALESCE(r.tenant_id, 'default') AS tenant_id FROM events e "
            "LEFT JOIN runs r ON r.id = e.run_id"
        ):
            if row["target"] is not None:
                try:
                    _decrypt_text(row["target"], table="events", record_id=row["id"], field="target",
                                  tenant_id=row["tenant_id"] or "default",
                                  context=_event_ctx(row["run_id"], row["time"], row["event"],
                                                     row["mode"], row["decoy"], row["blocked"]),
                                  _primary_only=True)
                except DatabaseCryptoError:
                    return False
    return True

def save_tool(path, manifest, tenant_id: str | None = None):
    if not isinstance(path, str) or not path or len(path) > 512 or "\x00" in path:
        raise ValueError("invalid tool path")
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    safe_manifest = redact.redact_value(manifest, redact_keys=True)
    man_json = json.dumps(safe_manifest)
    if len(man_json) > MAX_MANIFEST_CHARS:
        raise ValueError("manifest too large")
    eff_tenant = _resolve_tenant(tenant_id, write=True)
    # Plaintext metadata column: redact secret-shaped content before storage.
    safe_path = redact.redact_text(path)
    with connect() as con:
        existing = con.execute(
            "SELECT id FROM tools WHERE path = ? AND tenant_id = ?",
            (safe_path, eff_tenant),
        ).fetchone()
        if existing:
            tool_id = existing["id"]
        else:
            tool_id = con.execute(
                "INSERT INTO tools (path, manifest, tenant_id) VALUES (?, NULL, ?)",
                (safe_path, eff_tenant),
            ).lastrowid
        enc_manifest = _encrypt_text(man_json, table="tools", record_id=tool_id, field="manifest",
                                     tenant_id=eff_tenant, context=_tool_ctx(safe_path))
        con.execute("UPDATE tools SET manifest = ? WHERE id = ?", (enc_manifest, tool_id))
        return tool_id


def get_tool(tool_id, tenant_id: str | None = None):
    eff_tenant = _resolve_tenant(tenant_id)
    with connect() as con:
        row = con.execute(
            "SELECT * FROM tools WHERE id = ? AND tenant_id = ?", (tool_id, eff_tenant)
        ).fetchone()
    if not row:
        return None
    raw_man = _decrypt_text(row["manifest"], table="tools", record_id=row["id"], field="manifest",
                            tenant_id=row["tenant_id"] or "default", context=_tool_ctx(row["path"]))
    if raw_man is not None and len(raw_man) > MAX_MANIFEST_CHARS:
        raise DatabaseCryptoError("stored manifest exceeds size limit")
    return dict(row, manifest=json.loads(raw_man) if raw_man else {})


def save_run(tool_id, args, report, tenant_id: str | None = None):
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    events = report.get("events", [])
    if not isinstance(events, list) or len(events) > MAX_EVENTS_PER_RUN:
        raise ValueError(f"report events must be a list of at most {MAX_EVENTS_PER_RUN}")
    for e in events:
        if not isinstance(e, dict):
            raise ValueError("report events must be objects")
        for field_name in ("time", "event", "target"):
            if field_name not in e:
                raise ValueError(f"report event missing {field_name!r}")
            if len(str(e[field_name])) > 4096:
                raise ValueError(f"report event {field_name} too long")
    safe_args = redact.redact_value(args, redact_keys=True)
    safe_result = redact.redact_value(report.get("result"), redact_keys=True)
    safe_error = redact.redact_text(str(report["error"])) if report.get("error") else None
    if safe_error is not None and len(safe_error) > 16384:
        safe_error = safe_error[:16384]
    eff_tenant = _resolve_tenant(tenant_id, write=True)
    with connect() as con:
        tool_row = con.execute("SELECT tenant_id FROM tools WHERE id = ?", (tool_id,)).fetchone()
        if not tool_row:
            raise LookupError(f"Unknown tool_id: {tool_id}")
        if (tool_row["tenant_id"] or "default").lower() != eff_tenant:
            raise PermissionError(f"tool_id {tool_id} is owned by a different tenant")
        created = datetime.now().isoformat()
        run_id = con.execute(
            "INSERT INTO runs (tool_id, created, args, result, error, tenant_id) VALUES (?, ?, NULL, NULL, NULL, ?)",
            (tool_id, created, eff_tenant),
        ).lastrowid
        _ctx = _run_ctx(tool_id, created)
        enc_args = _encrypt_text(json.dumps(safe_args), table="runs", record_id=run_id, field="args",
                                 tenant_id=eff_tenant, context=_ctx)
        enc_result = _encrypt_text(json.dumps(safe_result), table="runs", record_id=run_id, field="result",
                                   tenant_id=eff_tenant, context=_ctx)
        enc_error = _encrypt_text(safe_error, table="runs", record_id=run_id, field="error",
                                  tenant_id=eff_tenant, context=_ctx)
        con.execute(
            "UPDATE runs SET args = ?, result = ?, error = ? WHERE id = ?",
            (enc_args, enc_result, enc_error, run_id),
        )
        for e in events:
            # Plaintext metadata columns are redacted before storage and then
            # bound into the target ciphertext's AAD.
            ev_time = redact.redact_text(str(e["time"]))[:64]
            ev_event = redact.redact_text(str(e["event"]))[:128]
            ev_mode = redact.redact_text(str(e["mode"]))[:64] if e.get("mode") is not None else None
            ev_decoy = bool(e.get("decoy"))
            ev_blocked = bool(e.get("blocked", False))
            ev_id = con.execute(
                "INSERT INTO events (run_id, time, event, target, decoy, mode, blocked) VALUES (?, ?, ?, NULL, ?, ?, ?)",
                (run_id, ev_time, ev_event, ev_decoy, ev_mode, ev_blocked),
            ).lastrowid
            enc_tgt = _encrypt_text(
                redact.redact_text(str(e["target"])), table="events", record_id=ev_id, field="target",
                tenant_id=eff_tenant,
                context=_event_ctx(run_id, ev_time, ev_event, ev_mode, ev_decoy, ev_blocked),
            )
            con.execute("UPDATE events SET target = ? WHERE id = ?", (enc_tgt, ev_id))
    return run_id


def _run_dict(row):
    d = dict(row)
    run_id = d["id"]
    _ten = d.get("tenant_id") or "default"
    _ctx = _run_ctx(d.get("tool_id"), d.get("created"))
    raw_args = _decrypt_text(d.get("args"), table="runs", record_id=run_id, field="args",
                             tenant_id=_ten, context=_ctx)
    raw_res = _decrypt_text(d.get("result"), table="runs", record_id=run_id, field="result",
                            tenant_id=_ten, context=_ctx)
    raw_err = _decrypt_text(d.get("error"), table="runs", record_id=run_id, field="error",
                            tenant_id=_ten, context=_ctx)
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
    # Clamp: a negative SQLite LIMIT means "unlimited".
    try:
        eff_limit = int(limit)
    except (TypeError, ValueError):
        eff_limit = MAX_LIST_LIMIT
    eff_limit = max(1, min(eff_limit, MAX_LIST_LIMIT))
    eff_tenant = _resolve_tenant(tenant_id)
    with connect() as con:
        rows = con.execute(
            "SELECT * FROM runs WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
            (eff_tenant, eff_limit),
        )
        return [_run_dict(r) for r in rows]


def get_run(run_id, tenant_id: str | None = None):
    eff_tenant = _resolve_tenant(tenant_id)
    with connect() as con:
        row = con.execute(
            "SELECT * FROM runs WHERE id = ? AND tenant_id = ?",
            (run_id, eff_tenant),
        ).fetchone()
    return _run_dict(row) if row else None


def get_events(run_id, tenant_id: str | None = None):
    eff_tenant = _resolve_tenant(tenant_id)
    with connect() as con:
        owned = con.execute(
            "SELECT 1 FROM runs WHERE id = ? AND tenant_id = ?",
            (run_id, eff_tenant),
        ).fetchone()
        if not owned:
            return []
        rows = con.execute(
            "SELECT id, time, event, target, decoy, mode, blocked FROM events "
            "WHERE run_id = ? ORDER BY id LIMIT ?",
            (run_id, MAX_EVENTS_PER_RUN),
        )
        out = []
        for r in rows:
            dec_tgt = _decrypt_text(
                r["target"], table="events", record_id=r["id"], field="target",
                tenant_id=eff_tenant,
                context=_event_ctx(run_id, r["time"], r["event"], r["mode"], r["decoy"], r["blocked"]),
            )
            out.append({
                "time": r["time"],
                "event": r["event"],
                "target": dec_tgt,
                "decoy": bool(r["decoy"]),
                "mode": r["mode"],
                "blocked": bool(r["blocked"]),
            })
        return out
