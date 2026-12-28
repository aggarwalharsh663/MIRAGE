"""Categorized adversarial security-boundary regression suite for MIRAGE.

Organized by security boundary so auditors can run targeted checks directly:
    python -m unittest tests.test_security_boundaries -v

Note:
- These tests cover unit, integration, and in-process adversarial checks.
- Live Docker container isolation tests live in tests/test_docker_mode.py and
  require a running Linux Docker daemon (CI runs them on ubuntu-latest).
- In-process Python tests (mode='local') verify honest advisory downgrade
  behavior, NOT OS-enforced isolation against arbitrary hostile Python.
"""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import main as api_main
from api import security as api_sec
from core import access_audit, db, evidence_model, hunter, local_run, monitor, redact
from evaluation import run_eval
from mirage import sandbox as sb


class EvidenceModelBoundaryTests(unittest.TestCase):
    """Verify strict tri-state status and non-escalation across all consumers."""

    def test_missing_or_non_bool_evidence_never_becomes_verified(self):
        for payload in (
            None,
            "bad",
            {},
            {"evidence_verified": None},
            {"evidence_verified": "true"},
            {"evidence_verified": "verified"},
            {"evidence_verified": 1},
            {"evidence_verified": 0},
            {"evidence_verified": []},
        ):
            self.assertEqual(evidence_model.evidence_bool_status(payload), "unknown", repr(payload))
            self.assertEqual(run_eval._evidence_status(payload), "unknown", repr(payload))
            proj = evidence_model.project_trust_fields(payload)
            self.assertFalse(proj["evidence_verified"])
            self.assertFalse(proj["events_authenticated"])

    def test_snapshot_integrity_never_implies_event_authenticity(self):
        snap_only = {
            "evidence_verified": True,
            "snapshot_integrity_verified": True,
            "events_unforgeable": False,
            "event_authenticity": "container_authored_unverified",
            "evidence_completeness": "complete_snapshot_only",
        }
        report = access_audit.build_report(
            "tools/demo_tool",
            {"env": {}, "files": [], "network": []},
            [],
            needed={"env": [], "files": [], "network": [], "source": "manifest"},
            run_result=snap_only,
        )
        self.assertTrue(report["snapshot_integrity_verified"])
        self.assertFalse(report["events_authenticated"])
        self.assertEqual(report["event_authenticity"], "container_authored_unverified")

        with patch.object(local_run, "run_tool", return_value={**snap_only, "result": {}, "error": None, "events": []}):
            lr = local_run.run_local("tools/json_prettifier", 0, {"env": {}, "files": [], "network": []})
        self.assertFalse(lr["events_authenticated"])
        self.assertEqual(lr["evidence_completeness"], "complete_snapshot_only")

        with patch.object(hunter, "run_tool", return_value={**snap_only, "events": [], "error": None, "timed_out": False}), \
             patch.object(hunter, "MAX_RUNS", 1), \
             patch.object(hunter, "ENV_TESTS", []), \
             patch.object(hunter, "DATE_TESTS", []):
            hres = hunter.hunt("tools/json_prettifier")
        self.assertFalse(hres["rows"][0]["events_authenticated"])


class DockerReconciliationBoundaryTests(unittest.TestCase):
    """Verify exact Docker mock-request count, host:port, and path reconciliation."""

    def test_rejects_extra_forged_and_unobserved_events(self):
        observed = [{"path": "/a"}, {"path": "/b"}]
        ok, reason = sb._reconcile_mock_requests(
            observed,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 4,
        )
        self.assertFalse(ok)
        self.assertIn("observed=2:reported=4", reason)

        ok, reason = sb._reconcile_mock_requests(
            [],
            [{"type": "net_connect", "target": "('mock-server', 9999)"}],
        )
        self.assertFalse(ok)
        self.assertIn("observed=0:reported=1", reason)

        # Default require_paths=True fails closed when host/port-only events omit URL paths.
        ok, reason = sb._reconcile_mock_requests(
            observed,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 2,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "mock_request_paths_missing")

        # Unexpected non-mock destination (evil.example:443) must NEVER be ignored.
        ok, reason = sb._reconcile_mock_requests(
            [],
            [{"type": "net_connect", "target": "evil.example:443"}],
        )
        self.assertFalse(ok)
        self.assertIn("unexpected_net_connect_event:count=1", reason)

        ok, reason = sb._reconcile_mock_requests(
            [{"path": "/a"}],
            [
                {"type": "net_connect", "target": "http://mock-server:9999/a"},
                {"type": "net_connect", "target": "evil.example:443"},
            ],
        )
        self.assertFalse(ok)
        self.assertIn("unexpected_net_connect_event:count=1", reason)


class SQLiteBoundaryAndMigrationTests(unittest.TestCase):
    """Verify strict SQLite config parsing and atomic quoted-COLLATE refusal."""

    def test_strict_config_and_profile_override(self):
        base = {"MIRAGE_DENY_SQLITE_LOCAL": "", "MIRAGE_DEPLOYMENT_PROFILE": "local", "MIRAGE_REQUIRE_DOCKER": "0"}
        with patch.dict(os.environ, base, clear=False):
            self.assertEqual(monitor.effective_sqlite_local_mode(), "advisory_allowed")
            with patch.dict(os.environ, {"MIRAGE_DENY_SQLITE_LOCAL": "maybe"}):
                with self.assertRaises(ValueError):
                    monitor.effective_sqlite_local_mode()
            with patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": "external", "MIRAGE_DENY_SQLITE_LOCAL": "0"}):
                self.assertEqual(monitor.effective_sqlite_local_mode(), "denied_strict_profile")

    def test_quoted_collate_refused_atomically(self):
        for col_ddl in ('tag TEXT COLLATE "NOCASE"', "tag TEXT COLLATE [NOCASE]", "tag TEXT COLLATE `NOCASE`"):
            with tempfile.TemporaryDirectory() as td:
                dbp = Path(td) / "legacy.db"
                con = sqlite3.connect(dbp)
                con.execute(
                    "CREATE TABLE tools ("
                    "id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, "
                    f"manifest TEXT, tenant_id TEXT NOT NULL DEFAULT 'default', {col_ddl})"
                )
                con.execute("INSERT INTO tools (path, manifest, tag) VALUES ('t/a', '{}', 'Alpha')")
                con.commit()
                before_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()[0]
                con.close()
                with patch.object(db, "DB_PATH", dbp):
                    with self.assertRaises(RuntimeError):
                        with db.connect():
                            pass
                con = sqlite3.connect(dbp)
                after_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()[0]
                con.close()
                self.assertEqual(after_sql, before_sql)


class ProvenanceAndAPIBoundaryTests(unittest.TestCase):
    """Verify anti-forgery provenance summary, default headers, and exact path matching."""

    def test_forged_host_label_and_exact_route_boundaries(self):
        summary = api_main._events_provenance_summary([
            {"event": "host_mock_request", "target": "POST /exfil", "host_authenticated": True},
        ])
        self.assertEqual(summary["host_observed_events"], 0)
        self.assertEqual(summary["unauthenticated_host_label_events"], 1)
        self.assertFalse(summary["all_events_host_authenticated"])

        self.assertTrue(api_main._path_needs_trust_headers("/runs"))
        self.assertTrue(api_main._path_needs_trust_headers("/runs/1/events"))
        self.assertFalse(api_main._path_needs_trust_headers("/runsXYZ"))
        self.assertFalse(api_main._path_needs_trust_headers("/runs-other"))

        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_sec.issue_token("boundary-tester", ("read",))
        hdrs = {"Authorization": f"Bearer {tok}"}
        with patch.object(api_main.db, "get_run", return_value={"id": 1}), \
             patch.object(api_main.db, "get_events", return_value=[{"event": "host_mock_request", "target": "GET /x"}]):
            resp = client.get("/runs/1/events", headers=hdrs)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers["x-mirage-host-observed-events"], "0")
            self.assertEqual(resp.headers["x-mirage-unauthenticated-host-label-events"], "1")
            self.assertEqual(resp.headers["x-mirage-all-events-host-authenticated"], "false")


class RedactionBoundaryTests(unittest.TestCase):
    """Verify unbounded trailing-s redaction without over-redacting harmless keys."""

    def test_unbounded_trailing_s_and_benign_keys(self):
        sentinel = "S3CR3T_BOUNDARY_VALUE"
        key = "credentials_list" + ("s" * 12)
        self.assertNotIn(sentinel, str(redact.redact_value({key: sentinel})))
        self.assertNotIn(sentinel, redact.redact_text(f"{key}={sentinel}"))
        self.assertEqual(redact.redact_value({"user_lists": "keep"})["user_lists"], "keep")

    def test_format_process_event_preserves_quoted_paths_with_spaces(self):
        out = redact.format_process_event(
            "subprocess.Popen",
            (None, '"C:\\Program Files\\Git\\cmd\\git.EXE" --secret-token=ABC123', None),
        )
        self.assertIn("git.EXE", out)
        self.assertNotIn("ABC123", out)
        self.assertIn("[REDACTED]", out)
        out_cp = redact.format_process_event(
            "_winapi.CreateProcess",
            (None, '"C:\\Program Files\\Git\\cmd\\git.EXE" --version', None),
        )
        self.assertIn("git.EXE", out_cp)
        self.assertNotIn("--version", out_cp)


if __name__ == "__main__":
    unittest.main()
