"""SQLite storage for submitted tools, runs and events."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime

from config import DB_PATH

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


@contextmanager
def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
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


def save_tool(path, manifest):
    with connect() as con:
        con.execute("INSERT INTO tools (path, manifest) VALUES (?, ?) "
                    "ON CONFLICT(path) DO UPDATE SET manifest = excluded.manifest",
                    (path, json.dumps(manifest)))
        return con.execute("SELECT id FROM tools WHERE path = ?", (path,)).fetchone()["id"]


def get_tool(tool_id):
    with connect() as con:
        row = con.execute("SELECT * FROM tools WHERE id = ?", (tool_id,)).fetchone()
    return dict(row, manifest=json.loads(row["manifest"])) if row else None


def save_run(tool_id, args, report):
    with connect() as con:
        run_id = con.execute(
            "INSERT INTO runs (tool_id, created, args, result, error) VALUES (?, ?, ?, ?, ?)",
            (tool_id, datetime.now().isoformat(), json.dumps(args),
             json.dumps(report["result"]), report["error"])).lastrowid
        con.executemany(
            "INSERT INTO events (run_id, time, event, target, decoy, mode, blocked) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(run_id, e["time"], e["event"], e["target"], e["decoy"], e.get("mode"), e.get("blocked", False))
             for e in report["events"]])
    return run_id


def _run_dict(row):
    return dict(row, args=json.loads(row["args"]), result=json.loads(row["result"]))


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
        return [dict(r, decoy=bool(r["decoy"]), blocked=bool(r["blocked"])) for r in rows]
