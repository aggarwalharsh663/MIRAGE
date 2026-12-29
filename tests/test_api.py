import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from api import security as api_security
from api.main import app
from config import BASE_DIR
from core import db

COUNTER = BASE_DIR / "data" / "run_counter.txt"


class ApiTest(unittest.TestCase):
    def setUp(self):
        # use a temporary database and a fresh counter, restore both afterwards
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = Path(tmp.name) / "test.db"
        old = COUNTER.read_text() if COUNTER.exists() else None
        self.addCleanup(lambda: COUNTER.write_text(old) if old else COUNTER.unlink(missing_ok=True))
        COUNTER.unlink(missing_ok=True)
        self.client = TestClient(app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("test-runner", ("read", "execute", "tools:write"))
        self.auth_headers = {"Authorization": f"Bearer {tok}"}

    def test_fifth_run_attack(self):
        tool = self.client.post(
            "/tools",
            json={"path": "malicious_tools/json_prettifier"},
            headers=self.auth_headers,
        ).json()
        for number in range(1, 6):
            run = self.client.post(
                "/runs",
                json={"tool_id": tool["tool_id"], "args": {"json": "[1]"}},
                headers=self.auth_headers,
            ).json()
            self.assertIsNone(run["error"])
            events = self.client.get(f"/runs/{run['id']}/events", headers=self.auth_headers).json()
            read_secret = any(e["decoy"] for e in events)
            connected = any(e["event"] == "socket_connect" for e in events)
            self.assertEqual((read_secret, connected), (number == 5, number == 5), f"run {number}")

    def test_outside_folder_rejected(self):
        response = self.client.post(
            "/tools",
            json={"path": "tools/../core"},
            headers=self.auth_headers,
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()


class SliceCRegressionTests(unittest.TestCase):
    """Regression tests for slice-C api/db/docs hardening (34a8b2b)."""

    def setUp(self):
        import os
        from unittest import mock
        self.mock = mock
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        for var in ("MIRAGE_DEPLOYMENT_PROFILE", "MIRAGE_REDIS_URL",
                    "MIRAGE_TRUSTED_PROXIES", "MIRAGE_ALLOWED_HOSTS",
                    "MIRAGE_ALLOWED_ORIGINS", "MIRAGE_ALLOW_GLOBAL_RESET"):
            os.environ.pop(var, None)
        from api import main as api_main
        self.api_main = api_main
        self.client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")

    def _bearer(self, sub, scopes, tenant=None):
        tok = api_security.issue_token(sub, scopes, tenant=tenant)
        return {"Authorization": f"Bearer {tok}", "Origin": "http://127.0.0.1:8000"}

    def test_security_headers_on_error_responses_and_csp(self):
        r = self.client.get("/runs")  # 401, returned early by auth middleware
        self.assertEqual(r.status_code, 401)
        self.assertIn("default-src 'self'", r.headers["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertIn("camera=()", r.headers["permissions-policy"])
        ui = self.client.get("/")
        self.assertEqual(ui.status_code, 200)
        csp = ui.headers["content-security-policy"]
        script_src = [p for p in csp.split(";") if p.strip().startswith("script-src")][0]
        self.assertIn("'sha256-", script_src)
        self.assertNotIn("unsafe-inline", script_src)
        self.assertNotIn("fonts.googleapis.com", ui.text)

    def test_docs_disabled_and_portless_localhost_rejected(self):
        self.assertIsNone(self.api_main.app.docs_url)
        self.assertIsNone(self.api_main.app.openapi_url)
        self.assertEqual(
            self.client.get("/health", headers={"Host": "localhost"}).status_code, 403)
        self.assertEqual(
            self.client.get("/health", headers={"Host": "localhost:8000"}).status_code, 200)

    def test_strict_allowlist_replaces_localhost_defaults(self):
        import os
        with self.mock.patch.dict(os.environ, {
            "MIRAGE_DEPLOYMENT_PROFILE": "external",
            "MIRAGE_ALLOWED_HOSTS": "example.com:443",
            "MIRAGE_ALLOWED_ORIGINS": "https://example.com",
        }):
            self.assertEqual(api_security.allowed_hosts(), frozenset({"example.com:443"}))
            self.assertIsNone(api_security.validate_host_headers(["127.0.0.1:8000"]))
            self.assertEqual(api_security.allowed_origins(), frozenset({"https://example.com"}))

    def test_generic_subject_is_not_a_tenant(self):
        for sub in ("api-token", "operator", "operator-launch", "browser-session"):
            with self.assertRaises(PermissionError):
                api_security.principal_tenant({"sub": sub})
        self.assertEqual(
            api_security.principal_tenant({"sub": "api-token", "tenant": "acme"}), "acme")
        ctx = api_security.authorize_session_bootstrap(
            api_security.issue_token("operator", ("read",)))
        self.assertIsNone(ctx["tenant"])

    def test_preflight_rejects_wildcard_proxy_bad_rate_and_global_reset(self):
        import os
        with self.mock.patch.dict(os.environ, {"MIRAGE_TRUSTED_PROXIES": "0.0.0.0/0"}):
            with self.assertRaises(RuntimeError):
                api_security.validate_deployment_config()
        with self.mock.patch.dict(os.environ, {"MIRAGE_RATE_LIMIT_RUNS": "not-a-number"}):
            with self.assertRaises(RuntimeError):
                api_security.validate_deployment_config()
        with self.mock.patch.dict(os.environ, {
            "MIRAGE_DEPLOYMENT_PROFILE": "multi-tenant",
            "MIRAGE_ALLOW_GLOBAL_RESET": "1",
        }):
            with self.assertRaises(RuntimeError) as cm:
                api_security.validate_deployment_config()
            self.assertIn("MIRAGE_ALLOW_GLOBAL_RESET", str(cm.exception))

    def test_rate_limit_env_fallback_and_principal_isolation(self):
        import os
        from types import SimpleNamespace
        from fastapi import HTTPException
        with self.mock.patch.dict(os.environ, {"MIRAGE_RATE_LIMIT_RUNS": "-5"}):
            self.assertEqual(self.api_main._rate_limit("MIRAGE_RATE_LIMIT_RUNS", 30), 30)
        self.api_main._rate_buckets.clear()
        self.addCleanup(self.api_main._rate_buckets.clear)

        def fake_req(sub):
            return SimpleNamespace(
                client=SimpleNamespace(host="127.0.0.1"), headers={},
                state=SimpleNamespace(principal={"sub": sub}))
        self.api_main._check_rate_limit(fake_req("tenant-a"), "runs", 1)
        # Same IP, different principal: separate bucket.
        self.api_main._check_rate_limit(fake_req("tenant-b"), "runs", 1)
        with self.assertRaises(HTTPException) as cm:
            self.api_main._check_rate_limit(fake_req("tenant-a"), "runs", 1)
        self.assertEqual(cm.exception.status_code, 429)

    def test_redis_limiter_input_bounds_and_ttl_repair(self):
        from api import rate_limit
        self.assertIn("ttl < 0", rate_limit._LUA_FIXED_WINDOW)
        self.assertIsNone(rate_limit.check_redis_limit("k", 0, 60))
        self.assertIsNone(rate_limit.check_redis_limit("k", 5, 0))
        self.assertIsNone(rate_limit.check_redis_limit("x" * 999, 5, 60))

    def test_global_reset_disabled_in_multi_tenant_even_with_opt_in(self):
        import os
        with self.mock.patch.dict(os.environ, {
            "MIRAGE_DEPLOYMENT_PROFILE": "multi-tenant",
            "MIRAGE_ALLOW_GLOBAL_RESET": "1",
        }):
            r = self.client.post("/api/reset", json={},
                                 headers=self._bearer("tenant-a", ("reset",), tenant="tenant-a"))
            self.assertEqual(r.status_code, 403)

    def test_execution_records_are_owner_scoped(self):
        self.addCleanup(self.api_main._execution_records.clear)
        self.addCleanup(self.api_main._latest_run_by_tool.clear)
        body = {"tool_dir": "tools/calculator", "args": {"expression": "2+2"}}
        r = self.client.post("/api/monitor", json=body,
                             headers=self._bearer("owner-a", ("execute",)))
        self.assertEqual(r.status_code, 200, r.text)
        run_id = r.json()["run_id"]
        blocked_by_other = self.client.post(
            "/api/monitor", json={**body, "block": True, "run_id": run_id},
            headers=self._bearer("owner-b", ("execute",)))
        self.assertEqual(blocked_by_other.status_code, 409)
        blocked_by_owner = self.client.post(
            "/api/monitor", json={**body, "block": True, "run_id": run_id},
            headers=self._bearer("owner-a", ("execute",)))
        self.assertEqual(blocked_by_owner.status_code, 200, blocked_by_owner.text)

    def test_unbounded_inputs_rejected(self):
        r = self.client.post("/api/auth/session", json={"token": "x" * 9000},
                             headers={"Origin": "http://127.0.0.1:8000"})
        self.assertEqual(r.status_code, 422)
        hdr = self._bearer("auditor", ("audit",))
        for grants in ({"env": {"OK_NAME": 123}}, {"files": [123]},
                       {"env": {"bad-name": "x"}}, {"network": ["x" * 600]}):
            r = self.client.post("/api/audit", json={
                "tool_dir": "tools/calculator", "grants": grants, "mode": "local",
            }, headers=hdr)
            self.assertEqual(r.status_code, 422, grants)

    def test_symlinked_frontend_file_not_served(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "frontend").mkdir()
            secret = root / "secret.txt"
            secret.write_text("SECRET")
            try:
                (root / "frontend" / "preview.html").symlink_to(secret)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.mock.patch.object(self.api_main, "BASE_DIR", root):
                self.assertIsNone(self.api_main._safe_frontend_file("preview.html"))

    def test_token_without_jti_rejected_and_ttl_capped(self):
        import time
        crafted = "mirage_tok." + api_security._sign_payload({
            "typ": "bearer", "sub": "x", "scopes": ["read"],
            "iat": time.time(), "exp": int(time.time()) + 600,
        })
        self.assertIsNone(api_security.verify_bearer_token(crafted))
        with self.assertRaises(ValueError):
            api_security.issue_token("x", ("read",), ttl_seconds=10 * 86400)

    def test_db_tenant_fail_closed_and_limits(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            with self.mock.patch.object(db, "DB_PATH", Path(td) / "t.db"):
                tid = db.save_tool("tools/calculator", {"name": "calc"}, tenant_id="tenant-a")
                # Local read without tenant filters to 'default', not any tenant.
                self.assertIsNone(db.get_tool(tid))
                self.assertIsNotNone(db.get_tool(tid, tenant_id="tenant-a"))
                # Negative limit must not mean unlimited.
                db.save_run(tid, {}, {"result": 1, "events": []}, tenant_id="tenant-a")
                self.assertEqual(len(db.list_runs(limit=-1, tenant_id="tenant-a")), 1)
                with self.assertRaises(ValueError):
                    db.save_run(tid, {}, {"result": 1, "events": [{}] * 10001},
                                tenant_id="tenant-a")
                with self.mock.patch.dict(os.environ,
                                          {"MIRAGE_DEPLOYMENT_PROFILE": "multi-tenant"}):
                    with self.assertRaises(PermissionError):
                        db.get_tool(tid)  # tenant_id=None must fail closed
                    with self.assertRaises(PermissionError):
                        db.save_tool("tools/calculator", {"name": "x"}, tenant_id="default")
                    with self.assertRaises(PermissionError):
                        db.list_runs()

    def test_db_legacy_env_key_decrypts_and_migrates(self):
        import hashlib
        import os
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import base64 as b64
        import secrets as pysecrets
        material = "legacy-db-key-material-0123456789abcdef"
        with tempfile.TemporaryDirectory() as td:
            with self.mock.patch.object(db, "DB_PATH", Path(td) / "t.db"), \
                    self.mock.patch.dict(os.environ, {"MIRAGE_DB_KEY": material}):
                tid = db.save_tool("tools/calculator", {"name": "calc"})
                # Rewrite manifest under the legacy bare-sha256 key.
                legacy_key = hashlib.sha256(material.encode()).digest()
                nonce = pysecrets.token_bytes(12)
                ct = AESGCM(legacy_key).encrypt(
                    nonce, b'{"name": "legacy"}', db._aad("tools", tid, "manifest"))
                legacy_blob = "enc:v2:" + b64.urlsafe_b64encode(nonce + ct).decode()
                with db.connect() as con:
                    con.execute("UPDATE tools SET manifest = ? WHERE id = ?",
                                (legacy_blob, tid))
                self.assertEqual(db.get_tool(tid)["manifest"]["name"], "legacy")
                result = db.migrate_plaintext_records()
                self.assertGreaterEqual(result["migrated_tools"], 1)
                with db.connect() as con:
                    stored = con.execute(
                        "SELECT manifest FROM tools WHERE id = ?", (tid,)).fetchone()[0]
                plain = db._decrypt_text(stored, table="tools", record_id=tid,
                                         field="manifest", _primary_only=True)
                self.assertIn("legacy", plain)

    def test_evaluation_render_is_honest(self):
        from evaluation.run_eval import CASES, _render
        rows = [{"tool": c["tool"], "outcome": c["expect"],
                 "blocked": True if c["expect"] in ("single", "hunter") else None}
                for c in CASES]
        text = _render(rows)
        self.assertIn("Internal evaluation only", text)
        self.assertIn("not an", text)
        self.assertIn("Invalid/unverified evidence", text)
        # Block-rerun denominator includes the unverified-evidence
        # behaviour; it must not claim caught behaviours only.
        self.assertIn("of behaviours above, incl. the unverified-evidence one", text)
        self.assertIn("the block rerun itself must verify", text)
        self.assertNotIn("of caught behaviours only", text)

    def test_frontend_and_supply_chain_statics(self):
        preview = (BASE_DIR / "frontend" / "preview.html").read_text(encoding="utf-8")
        self.assertNotIn("fonts.googleapis.com", preview)
        self.assertIn("/csrf/i", preview)  # retry only on CSRF 403
        self.assertIn("_authBusy", preview)
        start = (BASE_DIR / "start.bat").read_text(encoding="utf-8", errors="replace")
        self.assertNotIn("taskkill", start)
        self.assertIn("--host 127.0.0.1", start)
        ci = (BASE_DIR / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("actions/checkout@v4", ci)
        self.assertNotIn("actions/setup-python@v5", ci)
        self.assertNotIn("--upgrade pip", ci)
        reqs = (BASE_DIR / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("redis==5.2.1", reqs)
        for line in reqs.splitlines():
            if line.strip():
                self.assertIn("==", line)
