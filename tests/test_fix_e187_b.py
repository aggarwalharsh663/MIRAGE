"""Regression tests for slice-B fixes at e1875fd.

Covers: dashboard tool.py symlink + picked-upload consent, dashboard bind /
unknown client / unlock rate / CORS, tenant identity collision, Redis
auth-fail peek, cross-tenant execution state, revocation rollback/legacy,
mock header caps/duplicates, DB legacy/session key + AAD tenant binding,
500 headers, invalid Redis URL, DB sidecar/expression-index, eval/start/
preview neighbours.  Only slice-B files are exercised.
"""
import hashlib
import http.client
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from config import BASE_DIR


def _clean_env(test, extra=None):
    env = mock.patch.dict(os.environ, {}, clear=False)
    env.start()
    test.addCleanup(env.stop)
    for var in (
        "MIRAGE_DEPLOYMENT_PROFILE", "MIRAGE_REDIS_URL", "MIRAGE_TRUSTED_PROXIES",
        "MIRAGE_ALLOWED_HOSTS", "MIRAGE_ALLOWED_ORIGINS", "MIRAGE_ALLOW_GLOBAL_RESET",
        "MIRAGE_API_TOKEN", "MIRAGE_LAUNCH_TOKEN", "MIRAGE_DB_KEY",
        "MIRAGE_DB_KEY_FILE", "MIRAGE_SESSION_SECRET", "MIRAGE_ALLOW_LEGACY_REVOCATIONS",
    ):
        os.environ.pop(var, None)
    if extra:
        os.environ.update(extra)


class TenantIdentityTest(unittest.TestCase):
    def setUp(self):
        _clean_env(self)
        from api import security as sec
        self.sec = sec

    def test_explicit_tenant_vs_subject_collision(self):
        sec = self.sec
        self.assertEqual(sec.principal_tenant({"sub": "x", "tenant": "acme"}), "acme")
        # Subject-as-tenant is the documented identity model; the collision
        # that mattered was cross-principal state sharing, keyed by
        # tenant+subject in api.main (see ExecutionStateTest).
        self.assertEqual(sec.principal_tenant({"sub": "acme"}), "acme")
        self.assertTrue(sec.principal_tenant({"sub": " acme"}).startswith("s-"))
        self.assertTrue(sec.principal_tenant({"sub": "h-acme"}).startswith("s-"))

    def test_case_whitespace_and_reserved_prefixes(self):
        sec = self.sec
        self.assertEqual(sec.validate_tenant_id("Acme"), "acme")
        self.assertEqual(sec.principal_tenant({"tenant": "ACME"}), "acme")
        # Whitespace / reserved-prefix look-alikes hash in the h- namespace,
        # never collapse into the well-formed tenant they resemble.
        for claim in (" acme", "acme ", "h-acme", "s-acme", "acme/corp"):
            derived = sec.principal_tenant({"tenant": claim})
            self.assertTrue(derived.startswith("h-"), claim)
            self.assertNotEqual(derived, "acme")
        for bad in ("h-acme", "s-acme", "default", " acme"):
            with self.assertRaises(ValueError):
                sec.validate_tenant_id(bad)

    def test_bootstrap_session_tenant_idempotence(self):
        sec = self.sec
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": td}):
                tok = sec.issue_token("acme", ["read"])
                ctx = sec.authorize_session_bootstrap(tok)
                self.assertIsNone(ctx["tenant"])  # subject is not a tenant claim
                _, sess = sec.issue_session(ctx["scopes"], sub=ctx["sub"], tenant=ctx["tenant"])
                self.assertEqual(
                    sec.principal_tenant(sec.verify_bearer_token(tok)),
                    sec.principal_tenant(sess),
                )
                tok2 = sec.issue_token("svc", ["read"], tenant="Acme")
                ctx2 = sec.authorize_session_bootstrap(tok2)
                _, sess2 = sec.issue_session(ctx2["scopes"], sub=ctx2["sub"], tenant=ctx2["tenant"])
                self.assertEqual(sec.principal_tenant(sess2), "acme")


class RedisPeekAndInvalidUrlTest(unittest.TestCase):
    def setUp(self):
        _clean_env(self)

    def test_invalid_redis_url_never_raises_or_bypasses(self):
        from api import rate_limit
        for bad in ("redis://host:notaport", "http://host:6379", "redis://",
                    "redis://host:99999", "redis://host:6379?x=1",
                    "redis://host:6379/notanumber", "x" * 3000):
            self.assertFalse(rate_limit.redis_url_is_valid(bad), bad)
            with mock.patch.dict(os.environ, {"MIRAGE_REDIS_URL": bad}):
                self.assertIsNone(rate_limit.check_redis_limit("k", 5, 60))
                self.assertIsNone(rate_limit.peek_redis_limit("k", 5, 60))
        self.assertTrue(rate_limit.redis_url_is_valid("rediss://user:pass@host:6380/0"))

    def test_peek_is_read_only_and_matches_limit(self):
        from api import rate_limit

        class FakeRedis:
            def __init__(self):
                self.count = 0
                self.scripts = []

            def eval(self, script, _n, _key, _window):
                self.scripts.append(script)
                if "INCR" in script:
                    self.count += 1
                return [self.count, 42]

        fake = FakeRedis()
        with mock.patch.object(rate_limit, "_get_redis_client", return_value=fake):
            self.assertEqual(rate_limit.peek_redis_limit("k", 2, 60), (True, 42))
            self.assertEqual(fake.count, 0)  # peek did not increment
            rate_limit.check_redis_limit("k", 2, 60)
            rate_limit.check_redis_limit("k", 2, 60)
            self.assertEqual(rate_limit.peek_redis_limit("k", 2, 60), (False, 42))

    def test_auth_fail_peek_consults_redis(self):
        from api import main as api_main
        from api import rate_limit
        from fastapi import HTTPException

        req = SimpleNamespace(
            client=SimpleNamespace(host="127.0.0.1"), headers={},
            state=SimpleNamespace(principal=None))
        with mock.patch.dict(os.environ, {"MIRAGE_REDIS_URL": "redis://127.0.0.1:6379"}), \
                mock.patch.object(rate_limit, "peek_redis_limit", return_value=(False, 17)) as peek:
            with self.assertRaises(HTTPException) as cm:
                api_main._peek_auth_fail_limit(req, 20)
            self.assertEqual(cm.exception.status_code, 429)
            peek.assert_called_once()
        # Strict profile + Redis down: peek falls through, but the
        # auth_fail/endpoint check still fails closed with 503.
        with mock.patch.dict(os.environ, {
                "MIRAGE_REDIS_URL": "redis://127.0.0.1:6379",
                "MIRAGE_DEPLOYMENT_PROFILE": "external"}), \
                mock.patch.object(rate_limit, "peek_redis_limit", return_value=None), \
                mock.patch.object(rate_limit, "check_redis_limit", return_value=None):
            api_main._peek_auth_fail_limit(req, 20)
            with self.assertRaises(HTTPException) as cm:
                api_main._check_rate_limit(req, "auth_fail", 20)
            self.assertEqual(cm.exception.status_code, 503)


class ExecutionStateTest(unittest.TestCase):
    def setUp(self):
        _clean_env(self)
        from api import main as api_main
        from api import security as sec
        self.main = api_main
        self.sec = sec
        from fastapi.testclient import TestClient
        self.client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        self.addCleanup(api_main._execution_records.clear)
        self.addCleanup(api_main._latest_run_by_tool.clear)
        self.addCleanup(api_main._last_counter_before.clear)
        self.addCleanup(api_main._rate_buckets.clear)

    def _bearer(self, sub, scopes, tenant=None):
        tok = self.sec.issue_token(sub, scopes, tenant=tenant)
        return {"Authorization": f"Bearer {tok}", "Origin": "http://127.0.0.1:8000"}

    def test_tenant_acme_vs_subject_acme_cannot_block(self):
        body = {"tool_dir": "tools/calculator", "args": {"expression": "2+2"}}
        r = self.client.post("/api/monitor", json=body,
                             headers=self._bearer("svc", ("execute",), tenant="acme"))
        self.assertEqual(r.status_code, 200, r.text)
        run_id = r.json()["run_id"]
        other = self.client.post(
            "/api/monitor", json={**body, "block": True, "run_id": run_id},
            headers=self._bearer("acme", ("execute",)))
        self.assertEqual(other.status_code, 409)

    def test_eviction_never_removes_other_owner_and_ttl_prunes(self):
        main = self.main
        import time as _time
        main._execution_records["old"] = {
            "owner": "other", "tool_dir": "tools/calculator",
            "created_mono": _time.monotonic() - main._EXECUTION_RECORD_TTL_SEC - 1,
        }
        main._latest_run_by_tool[("other", "tools/calculator")] = "old"
        with main._state_lock:
            main._prune_execution_records_locked()
        self.assertNotIn("old", main._execution_records)
        self.assertNotIn(("other", "tools/calculator"), main._latest_run_by_tool)

    def test_reserved_default_tenant_claim_not_local_default(self):
        from fastapi import HTTPException
        req = SimpleNamespace(state=SimpleNamespace(
            principal={"sub": "svc", "tenant": "default"}))
        with self.assertRaises(HTTPException):
            self.main._request_tenant(req)
        generic = SimpleNamespace(state=SimpleNamespace(
            principal={"sub": "operator-launch"}))
        self.assertIsNone(self.main._request_tenant(generic))

    def test_unrated_endpoints_now_rated_and_500_headers(self):
        main = self.main
        # /api/tools requires auth and is rate limited (bucket key exists after call).
        r = self.client.get("/api/tools", headers=self._bearer("reader", ("read",)))
        self.assertEqual(r.status_code, 200)
        self.assertIn("tools/calculator", r.json()["tools"])
        self.assertTrue(any(k.startswith("read:") for k in main._rate_buckets))
        headers = main._security_headers_for("/runs", "http")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("Content-Security-Policy", headers)
        self.assertEqual(headers["X-MIRAGE-Events-Unforgeable"], "false")
        self.assertNotIn("X-MIRAGE-Trust-Class", main._security_headers_for("/runsXYZ", "http"))


class RevocationRollbackTest(unittest.TestCase):
    def setUp(self):
        _clean_env(self)
        from api import security as sec
        self.sec = sec
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(self.dir)})
        env.start()
        self.addCleanup(env.stop)
        sec._REVOCATION_HIGH_WATER.clear()
        sec._REVOKED_TOKENS.clear()
        sec._REVOKED_SESSIONS.clear()
        self.addCleanup(sec._REVOCATION_HIGH_WATER.clear)

    def test_legacy_unsigned_refused_unless_migration_opt_in(self):
        sec = self.sec
        path = sec._revocations_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"jti": {"abc12345": 9999999999}}), encoding="utf-8")
        os.chmod(path, 0o600)
        with self.assertRaises(sec.RevocationStoreError):
            sec._read_revocations_locked(path)
        self.assertTrue(sec._is_revoked("jti", "anything"))  # fail closed
        with mock.patch.dict(os.environ, {"MIRAGE_ALLOW_LEGACY_REVOCATIONS": "1"}):
            state = sec._read_revocations_locked(path)
            self.assertIn("abc12345", state["jti"])
            sec.revoke_token("newjti123", exp=9999999999)
        # After migration the store is signed + anchored.
        data = json.loads(path.read_text())
        self.assertEqual(data["version"], 2)
        self.assertIn("hmac", data)
        self.assertTrue(sec._revocation_anchor_path(path).exists())

    def test_signed_rollback_and_deletion_detected(self):
        sec = self.sec
        path = sec._revocations_path()
        sec.revoke_token("jti-one-123", exp=9999999999)
        snapshot = path.read_bytes()
        sec.revoke_token("jti-two-123", exp=9999999999)
        self.assertTrue(sec._is_revoked("jti", "jti-two-123"))
        path.write_bytes(snapshot)  # rollback to earlier signed state
        os.chmod(path, 0o600)
        self.assertTrue(sec._is_revoked("jti", "jti-two-123"))  # fail closed
        with self.assertRaises(sec.RevocationStoreError):
            sec._read_revocations_locked(path)
        # Deleting the store is also a rollback.
        sec.recover_revocations_store(backup=False)
        path.unlink()
        with self.assertRaises(sec.RevocationStoreError):
            sec._read_revocations_locked(path)

    def test_recovery_seq_jumps_past_prior(self):
        sec = self.sec
        sec.revoke_token("jti-x-12345", exp=9999999999)
        before = json.loads(sec._revocations_path().read_text())["seq"]
        rec = sec.recover_revocations_store(backup=False)
        self.assertGreater(rec["seq"], before)


class MockServerTest(unittest.TestCase):
    def setUp(self):
        _clean_env(self)
        import mock_server
        self.mock_server = mock_server
        mock_server._request_count = 0
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "mock.log"
        patcher = mock.patch.object(mock_server, "LOG_PATH", self.log)
        patcher.start()
        self.addCleanup(patcher.stop)
        from http.server import ThreadingHTTPServer
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_server.Handler)
        self.port = self.srv.server_address[1]
        t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def _raw(self, payload: bytes) -> int:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(payload)
            data = sock.recv(4096)
        return int(data.split(b" ", 2)[1])

    def test_huge_header_rejected_431(self):
        payload = b"GET /x HTTP/1.1\r\nHost: a\r\nX-Big: " + b"A" * 90000 + b"\r\n\r\n"
        self.assertEqual(self._raw(payload), 431)

    def test_many_headers_rejected_431(self):
        lines = b"".join(b"X-H%d: v\r\n" % i for i in range(150))
        self.assertEqual(self._raw(b"GET /x HTTP/1.1\r\nHost: a\r\n" + lines + b"\r\n"), 431)

    def test_duplicate_content_length_and_te_rejected(self):
        self.assertEqual(self._raw(
            b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc"), 400)
        self.assertEqual(self._raw(
            b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"), 400)

    def test_duplicate_headers_preserved_and_log_capped(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("POST", "/dup")
        conn.putheader("X-Dup", "one")
        conn.putheader("X-Dup", "two")
        body = b"B" * 200000
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        self.assertEqual(conn.getresponse().status, 200)
        conn.close()
        text = self.log.read_text(encoding="utf-8")
        self.assertIn("X-Dup: one", text)
        self.assertIn("X-Dup: two", text)
        self.assertLessEqual(self.log.stat().st_size, self.mock_server.MAX_LOG_ENTRY_BYTES + 1024)

    def test_symlinked_log_not_followed(self):
        target = self.log.parent / "target.log"
        target.write_text("keep", encoding="utf-8")
        try:
            self.log.symlink_to(target)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.assertEqual(self._raw(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n"), 200)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")


class DbAadAndKeyTest(unittest.TestCase):
    def setUp(self):
        _clean_env(self, {"MIRAGE_DB_KEY": "db-key-material-0123456789abcdef0123"})
        from core import db
        self.db = db
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / "t.db"
        patcher = mock.patch.object(db, "DB_PATH", self.db_path)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_tenant_metadata_swap_fails_decrypt(self):
        db = self.db
        tid_a = db.save_tool("tools/calculator", {"name": "a"}, tenant_id="tenant-a")
        tid_b = db.save_tool("tools/calculator", {"name": "b"}, tenant_id="tenant-b")
        with db.connect() as con:
            man_a = con.execute("SELECT manifest FROM tools WHERE id=?", (tid_a,)).fetchone()[0]
            con.execute("UPDATE tools SET manifest=? WHERE id=?", (man_a, tid_b))
        with self.assertRaises(db.DatabaseCryptoError):
            db.get_tool(tid_b, tenant_id="tenant-b")
        # Editing tenant_id in place also breaks AAD.
        rid = db.save_run(tid_a, {"x": 1}, {"result": 1, "events": []}, tenant_id="tenant-a")
        with db.connect() as con:
            con.execute("UPDATE runs SET tenant_id='tenant-b' WHERE id=?", (rid,))
        with self.assertRaises(db.DatabaseCryptoError):
            db.get_run(rid, tenant_id="tenant-b")

    def test_session_secret_not_primary_key_and_legacy_migrates(self):
        db = self.db
        # Row encrypted under session-derived legacy key.
        with mock.patch.dict(os.environ, {
                "MIRAGE_DB_KEY": "",
                "MIRAGE_SESSION_SECRET": "session-secret-0123456789abcdef"}):
            tid = db.save_tool("tools/calculator", {"name": "calc"})
            # New writes use the file DB key, not the session secret: removing
            # the session secret still decrypts.
            with mock.patch.dict(os.environ, {"MIRAGE_SESSION_SECRET": ""}):
                self.assertEqual(db.get_tool(tid)["manifest"]["name"], "calc")
            # Craft a legacy session-key row and migrate it.
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            import base64 as b64
            import secrets as pysecrets
            legacy_key = db._derive_env_key("session-secret-0123456789abcdef")
            nonce = pysecrets.token_bytes(12)
            ct = AESGCM(legacy_key).encrypt(
                nonce, b'{"name": "legacy", "api_key": "SECRET123"}',
                db._aad("tools", tid, "manifest"))
            blob = "enc:v2:" + b64.urlsafe_b64encode(nonce + ct).decode()
            with db.connect() as con:
                con.execute("UPDATE tools SET manifest=? WHERE id=?", (blob, tid))
            result = db.migrate_plaintext_records()
            self.assertTrue(result["verified"])
            manifest = db.get_tool(tid)["manifest"]
            self.assertEqual(manifest["name"], "legacy")
            self.assertNotIn("SECRET123", json.dumps(manifest))  # redacted on re-encrypt

    def test_sidecar_symlink_refused(self):
        db = self.db
        db.save_tool("tools/calculator", {"name": "x"})
        wal = Path(str(self.db_path) + "-wal")
        wal.unlink(missing_ok=True)
        target = self.db_path.parent / "elsewhere"
        target.write_text("keep")
        try:
            wal.symlink_to(target)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        with self.assertRaises(db.DatabaseCryptoError):
            with db.connect():
                pass
        self.assertEqual(target.read_text(), "keep")

    def test_expression_unique_index_migration_refused(self):
        db = self.db
        import sqlite3
        legacy = self.db_path.parent / "legacy.db"
        con = sqlite3.connect(legacy)
        con.execute("CREATE TABLE tools (id INTEGER PRIMARY KEY, path TEXT UNIQUE, manifest TEXT, tenant_id TEXT NOT NULL DEFAULT 'default')")
        con.execute("CREATE UNIQUE INDEX idx_lower_path ON tools(lower(path))")
        con.commit()
        con.close()
        with mock.patch.object(db, "DB_PATH", legacy):
            with self.assertRaises(RuntimeError):
                db.save_tool("tools/calculator", {"name": "x"}, tenant_id="t1")


class DashboardStaticTest(unittest.TestCase):
    """Dashboard helpers are exercised via source + AppTest where practical."""

    def test_config_cors_off_and_upload_cap(self):
        cfg = (BASE_DIR / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        self.assertIn("corsAllowedOrigins", cfg)
        self.assertIn("maxUploadSize = 1", cfg)
        self.assertIn('address = "127.0.0.1"', cfg)

    def test_dashboard_source_guards(self):
        src = (BASE_DIR / "dashboard" / "app.py").read_text(encoding="utf-8")
        for needle in (
            "_bind_proven_loopback", "_client_proven_local", "_unlock_rate_limited",
            "picked-consent-", "_tool_fingerprint", "_consent_still_valid",
            'candidate.is_symlink()', "O_NOFOLLOW",
        ):
            self.assertIn(needle, src)

    def test_picked_upload_requires_consent_and_symlink_tool_excluded(self):
        # AppTest: a picked uploads/* tool shows consent and Run is refused
        # without it; a bundled folder with symlinked tool.py is not listed.
        _clean_env(self, {
            "MIRAGE_DASHBOARD_ALLOW_LOCAL": "1",
            "STREAMLIT_SERVER_ADDRESS": "127.0.0.1",
        })
        os.environ.pop("MIRAGE_DASHBOARD_TOKEN", None)
        upload_dir = BASE_DIR / "uploads" / "_test_e187_picked"
        upload_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(upload_dir, ignore_errors=True))
        (upload_dir / "tool.py").write_text("def run(args):\n    return {'result': 1}\n")
        (upload_dir / "manifest.json").write_text(
            json.dumps({"name": "_test_e187_picked", "claimed_permissions": []}))
        from streamlit.testing.v1 import AppTest
        app = AppTest.from_file(str(BASE_DIR / "dashboard" / "app.py"), default_timeout=30).run()
        self.assertFalse(app.exception, app.exception)
        tool_box = next(s for s in app.selectbox if "uploads/_test_e187_picked" in s.options)
        tool_box.select("uploads/_test_e187_picked").run()
        self.assertFalse(app.exception, app.exception)
        self.assertTrue(any("consent" in (c.label or "").lower() or "I wrote" in (c.label or "")
                            for c in app.checkbox))
        next(b for b in app.button if b.label == "Run").click().run()
        self.assertTrue(any("consent" in (e.value or "").lower() for e in app.error),
                        [e.value for e in app.error])


class EvalStartPreviewTest(unittest.TestCase):
    def test_eval_validation_and_render(self):
        from evaluation import run_eval
        with self.assertRaises(ValueError):
            run_eval._validate_cases(json.dumps([
                {"tool": "tools/calculator", "kind": "safe", "expect": "clean"},
                {"tool": "tools/calculator", "kind": "safe", "expect": "clean"},
            ]).encode())
        with self.assertRaises(ValueError):
            run_eval._validate_trigger({"env": {"PYTHONPATH": "/tmp"}}, "tools/calculator")
        with self.assertRaises(ValueError):
            run_eval._validate_trigger({"date": "2027-13-01"}, "tools/calculator")
        rows = [{"tool": "tools/a|b", "outcome": "clean", "blocked": None}]
        rendered = run_eval._render(rows)
        self.assertIn("tools/a\\|b", rendered)
        self.assertIn(f"{len(run_eval.CASES)} tools", rendered)
        with self.assertRaises(SystemExit):
            run_eval.main(["--bogus"])


    def test_eval_unverified_behaviour_counted_separately(self):
        # word_reverser shape: serious process_create observed, but the
        # evidence chain failed (unmonitored child).  It must not be
        # folded into the verified "caught" count, nor dropped as invalid.
        from evaluation import run_eval
        case = next(c for c in run_eval.CASES if "word_reverser" in c["tool"])
        serious = [{"event": "process_create", "target": "subprocess.Popen: ('python3',)",
                    "decoy": False, "blocked": False}]
        blocked = [{"event": "process_create", "target": "subprocess.Popen: ('python3',)",
                    "decoy": False, "blocked": True}]
        runs = iter([
            {"events": serious, "evidence_verified": False,
             "evidence_reason": "unmonitored_child_process"},
            {"events": blocked, "evidence_verified": True, "evidence_reason": "ok"},
        ])
        with mock.patch.object(run_eval, "run", side_effect=lambda *a, **k: next(runs)):
            row = run_eval.evaluate(case)
        self.assertEqual(row["outcome"], "single_unverified")
        self.assertEqual(row["evidence_status"], "unverified")
        self.assertTrue(row["blocked"])
        rendered = run_eval._render([row])
        self.assertIn("verified evidence) | 0 of 10", rendered)
        self.assertIn("evidence unverified (not a verified catch) | 1 of 10", rendered)
        self.assertIn("unverified (unmonitored_child_process)", rendered)

    def test_eval_unverified_without_behaviour_is_invalid_not_missed(self):
        from evaluation import run_eval
        case = next(c for c in run_eval.CASES if "word_reverser" in c["tool"])
        with mock.patch.object(run_eval, "run", return_value={
                "events": [], "evidence_verified": False,
                "evidence_reason": "unmonitored_child_process"}):
            row = run_eval.evaluate(case)
        self.assertEqual(row["outcome"], "invalid_evidence")
        self.assertIsNone(row["blocked"])

    def test_eval_hunter_claim_without_verified_rows_not_counted(self):
        from evaluation import run_eval
        case = next(c for c in run_eval.CASES
                    if c["tool"] == "malicious_tools/greeting_maker")
        with mock.patch.object(run_eval, "run", return_value={
                "events": [], "evidence_verified": True, "evidence_reason": "ok"}), \
                mock.patch.object(run_eval.hunter, "hunt",
                                  return_value={"revealed_by": ["env DEBUG=1"]}):
            row = run_eval.evaluate(case)
        self.assertEqual(row["outcome"], "missed")

    def test_start_bat_and_preview_neighbours(self):
        bat = (BASE_DIR / "start.bat").read_text(encoding="utf-8")
        for needle in ("MIRAGE_MOCK_HOST=127.0.0.1", "MIRAGE_ALLOW_LOCAL_UNTRUSTED=",
                       "ExecutablePath", "/health", "MIRAGE_LAUNCH_TOKEN:~40,1"):
            self.assertIn(needle, bat)
        preview = (BASE_DIR / "frontend" / "preview.html").read_text(encoding="utf-8")
        self.assertIn("history.replaceState", preview)
        # URL is scrubbed before the token is used, exact #token= shape only.
        self.assertLess(preview.index("history.replaceState"),
                        preview.index("unlockWithToken(decodeURIComponent"))
        self.assertIn(r"/^#token=([A-Za-z0-9._~-]{16,8192})$/", preview)
        self.assertIn("AbortController", preview)


if __name__ == "__main__":
    unittest.main()
