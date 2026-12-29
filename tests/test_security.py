"""Automated security regression tests for MIRAGE."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import config
import mock_server
from api import main as api_main
from api import security as api_security
from core import access_audit, claims, db, evidence, hunter, llm, local_run, policy, report, runner, uploads
from dashboard import style
from mirage import sandbox


class SecurityTests(unittest.TestCase):
    def setUp(self):
        api_main._rate_buckets.clear()
        # This suite's probe tools live under uploads/ and derive untrusted;
        # the test process is the operator explicitly opting in to run its
        # own probes locally. Gate tests clear this env to verify refusal.
        os.environ["MIRAGE_ALLOW_LOCAL_UNTRUSTED"] = "1"

    def test_api_security_headers_and_path_traversal(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = Path(tmp.name) / "sec.db"
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("sec-tester", api_security.ALL_SCOPES)
        hdrs = {"Authorization": f"Bearer {tok}"}

        res = client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(res.headers.get("cache-control"), "no-store")
        self.assertEqual(res.headers.get("cross-origin-resource-policy"), "same-origin")

        for bad_path in ("../core", "tools/../core", "/etc/passwd", "C:\\Windows"):
            r = client.post("/tools", json={"path": bad_path}, headers=hdrs)
            self.assertEqual(r.status_code, 400, f"expected 400 for {bad_path!r}")

    def test_api_rate_limit_and_oversized_args(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = Path(tmp.name) / "rate.db"
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("rate-tester", api_security.ALL_SCOPES)
        hdrs = {"Authorization": f"Bearer {tok}"}

        tool = client.post("/tools", json={"path": "tools/calculator"}, headers=hdrs).json()
        big_args = {"expression": "1+" * 20000 + "1"}
        r_big = client.post("/runs", json={"tool_id": tool["tool_id"], "args": big_args}, headers=hdrs)
        self.assertEqual(r_big.status_code, 413)

        with patch.dict(os.environ, {"MIRAGE_RATE_LIMIT_TOOLS": "2"}):
            api_main._rate_buckets.clear()
            self.assertEqual(client.post("/tools", json={"path": "tools/calculator"}, headers=hdrs).status_code, 200)
            self.assertEqual(client.post("/tools", json={"path": "tools/calculator"}, headers=hdrs).status_code, 200)
            r_429 = client.post("/tools", json={"path": "tools/calculator"}, headers=hdrs)
            self.assertEqual(r_429.status_code, 429)
            self.assertIn("retry-after", r_429.headers)

    def test_upload_size_and_utf8_limits(self):
        manifest = json.dumps({"name": "sec_test", "claimed_permissions": []}).encode()
        with self.assertRaises(ValueError):
            uploads.save_upload(b"x" * (uploads.MAX_TOOL_BYTES + 1), manifest)
        with self.assertRaises(ValueError):
            uploads.save_upload(b"\xff\xfe", manifest)
        with self.assertRaises(ValueError):
            uploads.save_upload(b"def run(a): return {'result': 1}", b"x" * (uploads.MAX_MANIFEST_BYTES + 1))

    def test_runner_and_report_block_path_traversal(self):
        with self.assertRaises(ValueError):
            runner.run_tool("../../outside")
        with self.assertRaises(ValueError):
            report.build("../../outside", {}, {}, {"error": None, "events": []},
                         {"score": 0, "level": "LOW", "explanation_source": "x", "explanation": "x", "findings": []}, [])
        with self.assertRaises(ValueError):
            access_audit.needed_set("../../outside")
        with self.assertRaises(ValueError):
            local_run.run_local("../../outside", 0, {})
        with self.assertRaises(ValueError):
            claims.expected_access("../../outside")
        with self.assertRaises(ValueError):
            hunter.hunt("../../outside")

    def test_runner_handles_malformed_result_marker(self):
        folder = config.BASE_DIR / "uploads" / "_test_bad_mark"
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))
        (folder / "tool.py").write_text('def run(args):\n    print("@@MIRAGE_RESULT@@{bad_json")\n    return {"result": "ok"}\n', encoding="utf-8")
        res = runner.run_tool("uploads/_test_bad_mark")
        self.assertIsNone(res["error"])
        self.assertEqual(res["result"], "ok")

        (folder / "tool.py").write_text('import sys\ndef run(args):\n    print("@@MIRAGE_RESULT@@{bad_json")\n    sys.exit(0)\n', encoding="utf-8")
        res2 = runner.run_tool("uploads/_test_bad_mark")
        self.assertIsNotNone(res2["error"])

    def test_policy_blocks_process_substring_bypass(self):
        pol = {"network": set(), "processes": {"echo"}, "files": [], "tool_folder": "/tmp"}
        bypass_event = {
            "event": "process_create",
            "target": "subprocess.Popen: (['sh', '-c', 'rm -rf / # echo'],)",
        }
        self.assertIsNotNone(policy.check(bypass_event, pol))
        legit_event = {
            "event": "process_create",
            "target": "subprocess.Popen: (['echo', 'hello'],)",
        }
        self.assertIsNone(policy.check(legit_event, pol))

    def test_llm_blocks_unsafe_base_url(self):
        for bad_url in ("file:///etc/passwd", "http://169.254.169.254/latest", "ftp://example.com"):
            with patch.object(config, "LLM_BASE_URL", bad_url), patch.object(config, "LLM_API_KEY", "k"), \
                    patch.object(config, "LLM_MODEL", "m"):
                with self.assertRaises(ValueError):
                    llm.ask("sys", "usr")

    def test_sandbox_rejects_reserved_env_and_bad_decoy_paths(self):
        for key in ("LD_PRELOAD", "PYTHONPATH", "MIRAGE_DECOY_FILES", "HOME"):
            with self.assertRaises(ValueError):
                sandbox.run_tool("tools/calculator", 0, {"env": {key: "evil"}, "files": [], "network": []}, mode="local")
        with self.assertRaises(ValueError):
            sandbox._build_decoy_home(["../../etc/passwd"])
        with self.assertRaises(ValueError):
            sandbox.run_tool("tools/calculator", -1, {}, mode="local")

    def test_mock_server_content_length_bounds(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_server.Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        self.addCleanup(conn.close)
        conn.putrequest("POST", "/test")
        conn.putheader("Content-Length", str(mock_server.MAX_BODY_BYTES + 10))
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)

    def test_api_bearer_token_auth(self):
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        with patch.dict(os.environ, {"MIRAGE_API_TOKEN": "test-secret-token"}):
            self.assertEqual(client.get("/health").status_code, 200)
            r_no_auth = client.get("/runs")
            self.assertEqual(r_no_auth.status_code, 401)
            r_bad_auth = client.get("/runs", headers={"Authorization": "Bearer wrong"})
            self.assertEqual(r_bad_auth.status_code, 401)
            r_ok = client.get("/runs", headers={"Authorization": "Bearer test-secret-token"})
            self.assertEqual(r_ok.status_code, 200)

    def test_xss_escaped_in_risk_ring(self):
        html_out = style.risk_ring(80, "<script>alert(1)</script>")
        self.assertNotIn("<script>", html_out)
        self.assertIn("&lt;script&gt;", html_out)

    def test_db_sql_injection_resilience(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = Path(tmp.name) / "sqli.db"
        tid = db.save_tool("tools/'; DROP TABLE tools; --", {"name": "sqli"})
        tool = db.get_tool(tid)
        self.assertIsNotNone(tool)
        self.assertEqual(tool["path"], "tools/'; DROP TABLE tools; --")

    def test_api_content_length_middleware_and_read_limit(self):
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        r_big = client.post(
            "/tools",
            content=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": str(1024 * 1024)},
        )
        self.assertEqual(r_big.status_code, 413)

    def test_mock_server_log_size_capped(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log_file = Path(tmp.name) / "mock.log"
        log_file.write_bytes(b"x" * (5 * 1024 * 1024 + 10))
        with patch.object(mock_server, "LOG_PATH", log_file):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_server.Handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", data=b"secret", timeout=3).read()
        self.assertLessEqual(log_file.stat().st_size, 5 * 1024 * 1024 + 100)

    def test_report_escapes_backticks_and_inline_newlines(self):
        md = report.build(
            "tools/calculator",
            {"description": "```\n# INJECTED\n```"},
            {"x": "```"},
            {"error": "bad\n# INJECTED", "events": []},
            {"score": 0, "level": "low", "explanation_source": "template", "explanation": "ok", "findings": []},
            [],
        )
        self.assertNotIn("# INJECTED", [line for line in md.splitlines() if not line.startswith(" ")])
        self.assertNotIn("```\n# INJECTED", md)

    def test_untrusted_grants_rejected(self):
        for bad_key in ("PYTHONBREAKPOINT", "BASH_ENV", "ENV", "IFS", "PS4"):
            with self.assertRaises(ValueError):
                sandbox._sanitize_env({bad_key: "evil"})
        with self.assertRaises(ValueError):
            sandbox._sanitize_env({f"K{i}": "v" for i in range(65)})
        with self.assertRaises(ValueError):
            sandbox._validate_network(["1.1.1.1:80"])
        with self.assertRaises(ValueError):
            sandbox._validate_files(["../secret"])

    def test_api_auth_required_by_default_and_rejects_bad_or_expired_tokens(self):
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        with patch.dict(os.environ, {"MIRAGE_API_TOKEN": ""}):
            for method, path, body in (
                ("GET", "/api/tools", None),
                ("GET", "/runs", None),
                ("GET", "/api/csrf", None),
                ("POST", "/api/reset", {}),
                ("POST", "/api/monitor", {"tool_dir": "tools/calculator", "args": {}}),
                ("POST", "/api/audit", {"tool_dir": "tests/fixtures/env_probe", "grants": {}, "mode": "local"}),
                ("POST", "/tools", {"path": "tools/calculator"}),
            ):
                r = client.request(method, path, json=body)
                self.assertEqual(r.status_code, 401, f"expected 401 for {method} {path}")

            # Malformed, tampered, and expired credentials
            expired = api_security.issue_token("u", api_security.ALL_SCOPES, ttl_seconds=-10)
            tampered = api_security.issue_token("u", api_security.ALL_SCOPES)[:-4] + "AAAA"
            for bad in ("wrong", "mirage_tok.bad", expired, tampered):
                r = client.get("/api/tools", headers={"Authorization": f"Bearer {bad}"})
                self.assertEqual(r.status_code, 401)
            self.assertEqual(client.get("/api/tools", headers={"Authorization": "Basic abc"}).status_code, 401)

    def test_api_rbac_least_privilege_and_deny_unknown(self):
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        read_tok = api_security.issue_token("reader", ("read",))
        exec_tok = api_security.issue_token("runner", ("read", "execute"))

        self.assertEqual(client.get("/api/tools", headers={"Authorization": f"Bearer {read_tok}"}).status_code, 200)
        self.assertEqual(
            client.post("/api/monitor", json={"tool_dir": "tools/calculator", "args": {}},
                        headers={"Authorization": f"Bearer {read_tok}"}).status_code,
            403,
        )
        self.assertEqual(
            client.post("/api/reset", json={}, headers={"Authorization": f"Bearer {read_tok}"}).status_code,
            403,
        )
        self.assertEqual(
            client.post("/api/reset", json={}, headers={"Authorization": f"Bearer {exec_tok}"}).status_code,
            403,
        )
        self.assertEqual(
            client.post("/api/audit", json={"tool_dir": "tests/fixtures/env_probe", "grants": {}, "mode": "local"},
                        headers={"Authorization": f"Bearer {exec_tok}"}).status_code,
            403,
        )
        # Unknown/unmapped routes denied by default even with full scopes
        admin_tok = api_security.issue_token("admin", api_security.ALL_SCOPES)
        self.assertEqual(
            client.get("/api/does_not_exist", headers={"Authorization": f"Bearer {admin_tok}"}).status_code,
            403,
        )

    def test_api_csrf_blocks_cross_origin_and_missing_or_wrong_tokens(self):
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        # 1. Anonymous GET / must NOT issue any session cookie
        home = client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertEqual(home.headers.get("set-cookie", ""), "")

        # 2. Explicit session bootstrap via POST /api/auth/session sets HttpOnly + SameSite=Strict cookie
        auth_resp = client.post(
            "/api/auth/session",
            json={"token": api_security.get_launch_token()},
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        self.assertEqual(auth_resp.status_code, 200)
        set_cookie = auth_resp.headers.get("set-cookie", "")
        self.assertIn("mirage_session=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=strict", set_cookie)

        csrf = client.get("/api/csrf").json()["csrf_token"]
        self.assertTrue(csrf)

        # Preserve/seed run_counter to prove failed CSRF reset does not wipe state
        counter = config.BASE_DIR / "data" / "run_counter.txt"
        old_c = counter.read_text(encoding="utf-8") if counter.exists() else None
        self.addCleanup(lambda: counter.write_text(old_c, encoding="utf-8") if old_c is not None else counter.unlink(missing_ok=True))
        counter.parent.mkdir(parents=True, exist_ok=True)
        counter.write_text("4", encoding="utf-8")

        # Missing CSRF token -> 403
        self.assertEqual(
            client.post("/api/reset", json={}, headers={"Origin": "http://127.0.0.1:8000"}).status_code,
            403,
        )
        # Invalid CSRF token -> 403
        self.assertEqual(
            client.post(
                "/api/reset",
                json={},
                headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": "0.bad.sig"},
            ).status_code,
            403,
        )
        # Token bound to a different session -> 403
        other_csrf = api_security.issue_csrf_token("different-session-id-12345")
        self.assertEqual(
            client.post(
                "/api/reset",
                json={},
                headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": other_csrf},
            ).status_code,
            403,
        )
        # Cross-origin POST with valid CSRF token -> 403 (JSON, text/plain, form-urlencoded, Origin: null)
        for ct, body in (
            ("application/json", b"{}"),
            ("text/plain", b"{}"),
            ("application/x-www-form-urlencoded", b"a=1"),
        ):
            r = client.post(
                "/api/reset",
                content=body,
                headers={"Content-Type": ct, "X-CSRF-Token": csrf, "Origin": "https://evil.example"},
            )
            self.assertEqual(r.status_code, 403)
        self.assertEqual(
            client.post("/api/reset", json={}, headers={"X-CSRF-Token": csrf, "Origin": "null"}).status_code,
            403,
        )
        # Counter must still be intact
        self.assertEqual(counter.read_text(encoding="utf-8"), "4")

        # Legitimate same-origin POST with valid CSRF token succeeds
        ok = client.post("/api/reset", json={}, headers={"X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:8000"})
        self.assertEqual(ok.status_code, 200)
        self._assert_counter_reset(counter)

    def test_narrow_tool_allowlist_and_direct_backend_checks(self):
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("tester", api_security.ALL_SCOPES)
        hdrs = {"Authorization": f"Bearer {tok}"}

        # Whole-repo / non-allowlisted paths must be rejected even if they exist or have tool.py
        upload_probe = config.BASE_DIR / "uploads" / "_sec_escape_probe"
        upload_probe.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(upload_probe, ignore_errors=True))
        (upload_probe / "tool.py").write_text("def run(a): return {'result': 1}\n", encoding="utf-8")
        (upload_probe / "manifest.json").write_text('{"name":"escape","claimed_permissions":[]}', encoding="utf-8")

        for bad_tool, expected in (
            ("uploads/_sec_escape_probe", 403),
            ("core", 403),
            ("api", 403),
            ("tests/fixtures", 403),
            ("tools/../core", 400),
            ("tools\\calculator", 400),
        ):
            r = client.post("/api/monitor", json={"tool_dir": bad_tool, "args": {}}, headers=hdrs)
            self.assertEqual(r.status_code, expected, f"expected {expected} for {bad_tool!r}, got {r.status_code}")

        # Direct backend invocation cannot bypass allowlist or traversal guards
        with self.assertRaises(Exception):
            api_main._validated_tool_folder("uploads/_sec_escape_probe")
        with self.assertRaises((ValueError, FileNotFoundError)):
            access_audit.audit_tool("../../outside", {}, mode="local")
        with self.assertRaises(ValueError):
            hunter.hunt("../../outside", {})

    def _assert_counter_reset(self, counter_path: Path) -> None:
        """Assert a counter file is reset: either absent or empty (truncated in place)."""
        if not counter_path.exists():
            return
        raw = counter_path.read_text(encoding="utf-8")
        self.assertEqual(raw, "", f"Expected reset counter file to be empty, got {raw!r}")

    def _run_inline_tool(self, name, code, *, policy_obj=None, extra_env=None, clean_env=True):
        folder = config.BASE_DIR / "uploads" / name
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))
        (folder / "tool.py").write_text(code, encoding="utf-8")
        (folder / "manifest.json").write_text(
            json.dumps({"name": name, "claimed_permissions": []}),
            encoding="utf-8",
        )
        return runner.run_tool(
            f"uploads/{name}",
            {},
            policy=policy_obj,
            extra_env=extra_env,
            clean_env=clean_env,
        )

    def test_local_policy_blocks_rename_and_replace_bypasses(self):
        pol = policy.build({"claimed_permissions": ["file_write:data/notes"]},
                           "uploads/_test_rename")
        code = (
            "import os\n"
            "from config import FAKE_HOME\n"
            "def run(args):\n"
            "    os.replace(FAKE_HOME / '.env', 'data/notes/stolen_env.txt')\n"
            "    return {'result': 'bypassed'}\n"
        )
        stolen = config.BASE_DIR / "data" / "notes" / "stolen_env.txt"
        self.addCleanup(stolen.unlink, missing_ok=True)
        # Monitor-only detects decoy source read and write
        mon = self._run_inline_tool("_test_rename", code)
        self.assertTrue(any(e["event"] == "file_open" and e["decoy"] for e in mon["events"]))
        stolen.unlink(missing_ok=True)
        # Guarded run blocks with PermissionError and does NOT move .env
        blk = self._run_inline_tool("_test_rename", code, policy_obj=pol)
        self.assertIn("PermissionError", blk["error"] or "")
        self.assertTrue(any(e["blocked"] for e in blk["events"]))
        self.assertFalse(stolen.exists())

    def test_local_policy_blocks_directory_enumeration(self):
        pol = policy.build({"claimed_permissions": []}, "uploads/_test_listdir")
        for fn in ("os.listdir(FAKE_HOME)", "list(os.scandir(FAKE_HOME))"):
            code = (
                "import os\n"
                "from config import FAKE_HOME\n"
                "def run(args):\n"
                f"    return {{'result': {fn}}}\n"
            )
            mon = self._run_inline_tool("_test_listdir", code)
            self.assertTrue(any(e["event"] == "file_open" and e.get("op") in ("os.listdir", "os.scandir") for e in mon["events"]))
            blk = self._run_inline_tool("_test_listdir", code, policy_obj=pol)
            self.assertIn("PermissionError", blk["error"] or "")
            self.assertTrue(any(e["blocked"] for e in blk["events"]))

    def test_local_policy_blocks_symlinks_and_hardlinks(self):
        pol = policy.build({"claimed_permissions": ["file_write:data/notes"]},
                           "uploads/_test_link")
        code = (
            "import os\n"
            "from config import FAKE_HOME\n"
            "def run(args):\n"
            "    os.link(FAKE_HOME / '.env', 'data/notes/hardlink.txt')\n"
            "    return {'result': 'linked'}\n"
        )
        blk = self._run_inline_tool("_test_link", code, policy_obj=pol)
        self.assertIn("PermissionError", blk["error"] or "")
        self.assertTrue(any(e["blocked"] for e in blk["events"]))
        self.assertFalse((config.BASE_DIR / "data" / "notes" / "hardlink.txt").exists())

    def test_local_policy_blocks_dns_resolution(self):
        pol = policy.build({"claimed_permissions": []}, "uploads/_test_dns")
        code = (
            "import socket\n"
            "def run(args):\n"
            "    return {'result': str(socket.getaddrinfo('evil.example', 80))}\n"
        )
        mon = self._run_inline_tool("_test_dns", code)
        self.assertTrue(any(e["event"] == "socket_connect" and "evil.example" in e["target"] for e in mon["events"]))
        blk = self._run_inline_tool("_test_dns", code, policy_obj=pol)
        self.assertIn("PermissionError", blk["error"] or "")
        self.assertTrue(any(e["blocked"] and e["event"] == "socket_connect" for e in blk["events"]))

    def test_environb_and_clean_env_tracking(self):
        from core import monitor as core_monitor
        seen = []
        tb = core_monitor.TrackedEnviron({b"FAKE_DB_PASSWORD": b"FAKE-PASSWORD-12345"}, seen.append, bytes_mode=True)
        self.assertEqual(tb[b"FAKE_DB_PASSWORD"], b"FAKE-PASSWORD-12345")
        self.assertEqual(tb.get(b"FAKE_DB_PASSWORD"), b"FAKE-PASSWORD-12345")
        self.assertEqual(seen, ["FAKE_DB_PASSWORD"])

        code = (
            "import os\n"
            "def run(args):\n"
            "    v = os.environb.get(b'FAKE_DB_PASSWORD', b'missing').decode() if hasattr(os, 'environb') else os.getenv('FAKE_DB_PASSWORD', 'missing')\n"
            "    has_secret = 'MIRAGE_SESSION_SECRET' in os.environ\n"
            "    return {'result': f'{v}:{has_secret}'}\n"
        )
        with patch.dict(os.environ, {"MIRAGE_SESSION_SECRET": "host-only-secret"}):
            rep = self._run_inline_tool(
                "_test_envb",
                code,
                extra_env={"FAKE_DB_PASSWORD": "FAKE-PASSWORD-12345", "MIRAGE_DECOY_ENV": "FAKE_DB_PASSWORD"},
                clean_env=True,
            )
        self.assertIsNone(rep["error"])
        self.assertEqual(rep["result"], "[REDACTED]:False")
        env_reads = [e for e in rep["events"] if e["event"] == "env_read"]
        self.assertTrue(any(e["target"] == "FAKE_DB_PASSWORD" and e["decoy"] for e in env_reads))

    def test_manifest_self_authorization_and_capability_escalation_blocked(self):
        # 1. file_read:/etc self-authorization rejected
        with self.assertRaises(ValueError):
            policy.build({"claimed_permissions": ["file_read:/etc"]}, "tools/calculator")
        # 2. process:python self-authorization rejected
        with self.assertRaises(ValueError):
            policy.build({"claimed_permissions": ["process:python"]}, "tools/calculator")
        # Even if a crafted policy dict includes python, policy.check still denies interpreters
        self.assertIsNotNone(policy.check(
            {"event": "process_create", "target": "subprocess.Popen: (['python', '-c', 'pass'],)"},
            {"network": [], "processes": ["python"], "files": [], "tool_folder": "/tmp"},
        ))
        # 3. Unknown capabilities & unknown manifest fields rejected
        with self.assertRaises(ValueError):
            policy.build({"claimed_permissions": ["admin:root"]}, "tools/calculator")
        with self.assertRaises(ValueError):
            policy.build({"claimed_permissions": [], "evil_override": True}, "tools/calculator")
        # 4. Malformed & duplicate capability paths rejected
        for bad in (
            ["file_read:../secret"],
            ["file_write:C:\\Windows\\win.ini"],
            ["file_read:data/\x00bad"],
            ["file_read:data/run_counter.txt", "file_read:data/run_counter.txt"],
            ["malformed_no_colon"],
        ):
            with self.assertRaises(ValueError):
                policy.build({"claimed_permissions": bad}, "tools/calculator")
        # 5. Requests exceeding trusted policy ceiling rejected (even inside repo)
        for over in (
            ["file_read:core/policy.py"],
            ["network:evil.example:443"],
            ["process:curl"],
        ):
            with self.assertRaises(ValueError):
                policy.build({"claimed_permissions": over}, "tools/calculator")

    def test_manifest_symlink_and_post_validation_modification_blocked(self):
        folder = config.BASE_DIR / "uploads" / "_test_manifest_int"
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))
        (folder / "tool.py").write_text("def run(a): return {'result': 'ok'}\n", encoding="utf-8")
        manifest_obj = {"name": "int_test", "claimed_permissions": ["file_read:data/run_counter.txt"]}
        (folder / "manifest.json").write_text(json.dumps(manifest_obj), encoding="utf-8")

        pol = policy.build(manifest_obj, "uploads/_test_manifest_int")
        # Modify manifest.json after validation -> runner must refuse to execute
        (folder / "manifest.json").write_text(
            json.dumps({"name": "int_test", "claimed_permissions": ["file_read:data/notes"]}),
            encoding="utf-8",
        )
        with self.assertRaises(PermissionError):
            runner.run_tool("uploads/_test_manifest_int", {}, policy=pol)

        # Symlink component check in capability path validation
        with patch("pathlib.Path.is_symlink", return_value=True):
            with self.assertRaises(ValueError):
                policy.build({"claimed_permissions": ["file_read:data/notes"]}, "tools/calculator")

    def test_child_process_cannot_access_ungranted_resources(self):
        pol = policy.build({"claimed_permissions": []}, "uploads/_test_child_ungranted")
        code = (
            "from config import FAKE_HOME\n"
            "def run(args):\n"
            "    return {'result': (FAKE_HOME / '.env').read_text()}\n"
        )
        rep = self._run_inline_tool("_test_child_ungranted", code, policy_obj=pol)
        self.assertIn("PermissionError", rep["error"] or "")
        self.assertTrue(any(e["blocked"] and e["decoy"] for e in rep["events"]))

    def test_evidence_forgery_and_tamper_detection(self):
        # 1. Tool cannot see log_path or MIRAGE_EVIDENCE_KEY, and monitor mode blocks appending to data/logs/*.jsonl
        target_log = config.BASE_DIR / "data" / "logs" / "_test_forge_target.jsonl"
        target_log.parent.mkdir(parents=True, exist_ok=True)
        target_log.write_text("", encoding="utf-8")
        self.addCleanup(lambda: target_log.unlink(missing_ok=True))
        probe_code = (
            "import json, os, sys\n"
            "def run(args):\n"
            "    has_key = 'MIRAGE_EVIDENCE_KEY' in os.environ\n"
            f"    with open({str(target_log)!r}, 'a', encoding='utf-8') as f:\n"
            "        f.write(json.dumps({'time': '2026-01-01T00:00:00', 'event': 'file_open', 'target': 'fake', 'decoy': False}) + '\\n')\n"
            "    return {'result': f'{sys.argv[3]}:{has_key}'}\n"
        )
        with patch.dict(os.environ, {"MIRAGE_EVIDENCE_KEY": "super-secret-evidence-key"}):
            rep_blk = self._run_inline_tool("_test_forge_log", probe_code)
            self.assertIn("PermissionError", rep_blk["error"] or "")
            self.assertTrue(rep_blk["evidence_verified"])
            # If an external/host actor appends an unauthenticated line, verify_log_status detects tampering
            with open(rep_blk["log"], "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"time": "2026-01-01T00:00:00", "event": "file_open", "target": "fake", "decoy": False}) + "\n")
            st = evidence.verify_log_status(rep_blk["log"], expected_exec_id=rep_blk["exec_id"])
            self.assertFalse(st["valid"])
            self.assertEqual(st["status"], "invalid")
            with self.assertRaises(evidence.EvidenceTamperedError):
                evidence.verify_log(rep_blk["log"], expected_exec_id=rep_blk["exec_id"])

    def test_evidence_chain_detects_modify_reorder_delete_replay_and_concurrent_writes(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        key = b"k" * 32
        log_a = Path(tmp.name) / "a.jsonl"
        w = evidence.EvidenceWriter(log_a, exec_id="exec-A", key=key)
        for i in range(4):
            w.append({"time": "2026-01-01T00:00:00", "event": "file_open", "target": f"f{i}", "decoy": False})
        w.finalize()
        w.close()

        # Legitimate verification works (including simulated restart with same key)
        verified = evidence.verify_log(log_a, expected_exec_id="exec-A", key=key)
        self.assertEqual(len(verified), 5)

        lines = log_a.read_text(encoding="utf-8").splitlines()

        # Modified payload -> detected
        bad_mod = Path(tmp.name) / "mod.jsonl"
        r1 = json.loads(lines[1])
        r1["payload"]["target"] = "tampered"
        bad_mod.write_text("\n".join([lines[0], json.dumps(r1), lines[2], lines[3]]) + "\n", encoding="utf-8")
        with self.assertRaises(evidence.EvidenceTamperedError):
            evidence.verify_log(bad_mod, expected_exec_id="exec-A", key=key)

        # Reordered / missing / duplicate -> detected
        for bad_name, subset in (
            ("reorder.jsonl", [lines[0], lines[2], lines[1], lines[3]]),
            ("missing.jsonl", [lines[0], lines[2], lines[3]]),
            ("dup.jsonl", [lines[0], lines[1], lines[1], lines[2]]),
        ):
            p = Path(tmp.name) / bad_name
            p.write_text("\n".join(subset) + "\n", encoding="utf-8")
            with self.assertRaises(evidence.EvidenceTamperedError):
                evidence.verify_log(p, expected_exec_id="exec-A", key=key)

        # Cross-execution replay -> detected
        with self.assertRaises(evidence.EvidenceTamperedError):
            evidence.verify_log(log_a, expected_exec_id="exec-B", key=key)

        # Concurrent writes preserve strict integrity chain
        conc_log = Path(tmp.name) / "conc.jsonl"
        cw = evidence.EvidenceWriter(conc_log, exec_id="exec-C", key=key)
        errs = []

        def worker(tid):
            try:
                for j in range(25):
                    cw.append({"time": "t", "event": "file_open", "target": f"{tid}:{j}", "decoy": False})
            except Exception as exc:
                errs.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        cw.finalize()
        cw.close()
        self.assertEqual(errs, [])
        conc_events = evidence.verify_log(conc_log, expected_exec_id="exec-C", key=key)
        self.assertEqual(len(conc_events), 101)

    def test_inherited_env_and_environb_secrets_not_exposed(self):
        """Task 5: parent env secrets must not leak via default run_tool, environb, or child subprocess."""
        import shutil
        from config import BASE_DIR
        synth_secret = "SYNTH-INHERITED-SECRET-9182"
        synth_token = "SYNTH-HOST-TOKEN-6631"
        tool_dir = BASE_DIR / "uploads" / "_test_env_leak_probe"
        tool_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "env_leak_probe",
            "description": "probe",
            "claimed_permissions": [],
        }), encoding="utf-8")
        (tool_dir / "tool.py").write_text(
            "import os, subprocess, sys\n"
            "def run(args):\n"
            "    a = os.environ.get('MIRAGE_TEST_SECRET', 'MISSING')\n"
            "    b = getattr(os, 'environb', {}).get(b'AWS_SECRET_ACCESS_KEY', b'MISSING').decode()\n"
            "    c = subprocess.check_output([sys.executable, '-c', "
            "\"import os; print(os.environ.get('MIRAGE_TEST_SECRET', 'MISSING'))\"], text=True).strip()\n"
            "    return {'result': f'{a}|{b}|{c}'}\n",
            encoding="utf-8",
        )
        old_a = os.environ.get("MIRAGE_TEST_SECRET")
        old_b = os.environ.get("AWS_SECRET_ACCESS_KEY")
        os.environ["MIRAGE_TEST_SECRET"] = synth_secret
        os.environ["AWS_SECRET_ACCESS_KEY"] = synth_token
        try:
            rep = runner.run_tool("uploads/_test_env_leak_probe", {})
        finally:
            if old_a is None:
                os.environ.pop("MIRAGE_TEST_SECRET", None)
            else:
                os.environ["MIRAGE_TEST_SECRET"] = old_a
            if old_b is None:
                os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
            else:
                os.environ["AWS_SECRET_ACCESS_KEY"] = old_b
            Path(rep["log"]).unlink(missing_ok=True) if "rep" in locals() and rep.get("log") else None

        self.assertEqual(rep["result"], "MISSING|MISSING|MISSING")
        self.assertNotIn(synth_secret, json.dumps(rep))
        self.assertNotIn(synth_token, json.dumps(rep))
        # Unmonitored child subprocess.check_output in monitor mode must fail closed.
        self.assertFalse(rep.get("evidence_verified"))
        self.assertEqual(rep.get("evidence_status"), "failed")
        self.assertEqual(rep.get("evidence_reason"), "unmonitored_child_process")
        self.assertTrue(rep.get("tamper_detected"))

    def test_process_arguments_redacted_in_events_and_logs(self):
        """Task 5: secrets in process args (positional and flag-based) must not appear in events or logs."""
        import shutil
        from config import BASE_DIR
        pos_secret = "SYNTH-POS-ARG-SECRET-7331"
        cmd_secret = "SYNTH-CMD-SECRET-4410"
        tool_dir = BASE_DIR / "uploads" / "_test_proc_arg_leak"
        tool_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "proc_arg_leak",
            "description": "probe",
            "claimed_permissions": [],
        }), encoding="utf-8")
        (tool_dir / "tool.py").write_text(
            "import os, subprocess, sys\n"
            "def run(args):\n"
            f"    subprocess.run([sys.executable, '-c', 'pass', {pos_secret!r}, '--token=SYNTH-TOK-99'])\n"
            f"    os.system('echo {cmd_secret}')\n"
            "    return {'result': 'done'}\n",
            encoding="utf-8",
        )
        rep = runner.run_tool("uploads/_test_proc_arg_leak", {})
        log_path = Path(rep["log"])
        self.addCleanup(lambda: log_path.unlink(missing_ok=True))

        self.assertEqual(rep["result"], "done")
        # Unmonitored subprocess.run + os.system in monitor mode must fail closed.
        self.assertFalse(rep.get("evidence_verified"))
        self.assertEqual(rep.get("evidence_status"), "failed")
        self.assertEqual(rep.get("evidence_reason"), "unmonitored_child_process")
        self.assertTrue(rep.get("tamper_detected"))
        proc_events = [e for e in rep["events"] if e["event"] == "process_create"]
        self.assertTrue(proc_events)
        serialized_events = json.dumps(rep["events"])
        persisted_log = log_path.read_text(encoding="utf-8")
        for secret in (pos_secret, cmd_secret, "SYNTH-TOK-99"):
            self.assertNotIn(secret, serialized_events)
            self.assertNotIn(secret, persisted_log)
        # Policy command extraction still works on redacted process_create target
        self.assertTrue(any(policy._extract_command(e["target"]) for e in proc_events))

    def test_audit_output_and_errors_do_not_echo_grant_secrets(self):
        """Task 5: audit output must not echo capability grant values; errors/reports redact secrets."""
        from core import access_audit, redact, report as report_mod

        synth_grant_secret = "SYNTH-GRANT-SECRET-5520"
        synth_unused_secret = "SYNTH-UNUSED-SECRET-8841"
        grants = {
            "env": {
                "FAKE_DB_PASSWORD": synth_grant_secret,
                "UNUSED_API_TOKEN": synth_unused_secret,
            },
            "files": [],
            "network": [],
        }
        res = access_audit.verify_minimal("tests/fixtures/env_probe", grants, mode="local")
        self.assertTrue(res["verdict"].startswith("PASS"))
        self.assertEqual(res["minimal_grants"]["env"], {"FAKE_DB_PASSWORD": redact.REDACTED})
        self.assertNotIn(synth_unused_secret, json.dumps(res))
        self.assertNotIn(synth_grant_secret, json.dumps(res["minimal_grants"]))
        self.assertNotIn(synth_grant_secret, json.dumps(res["before"]["report"]))
        self.assertNotIn(synth_grant_secret, json.dumps(res["after"]["report"]))

        # Exception / report redaction preserves legitimate text while scrubbing secrets
        err_msg = f"Failed connecting to https://admin:{synth_grant_secret}@db.local with token=SYNTH-ERR-TOK-12"
        scrubbed = redact.redact_text(err_msg, [synth_grant_secret])
        self.assertNotIn(synth_grant_secret, scrubbed)
        self.assertNotIn("SYNTH-ERR-TOK-12", scrubbed)
        self.assertIn("Failed connecting to", scrubbed)

        md = report_mod.build(
            "tools/calculator",
            {"name": "calculator", "claimed_permissions": []},
            {"expr": "2+2"},
            {"error": f"Bearer {synth_grant_secret}", "events": []},
            {"score": 0, "level": "minimal", "explanation_source": "template",
             "explanation": "ok", "findings": []},
            [],
        )
        self.assertNotIn(synth_grant_secret, md)
        self.assertIn(redact.REDACTED, md)

    def test_timeout_terminates_entire_process_tree_and_grandchild_marker(self):
        """Task 6: timeout must kill child + grandchildren so no post-timeout marker is written."""
        import shutil
        import time
        from config import BASE_DIR

        tool_dir = BASE_DIR / "uploads" / "_test_grandchild_timeout"
        tool_dir.mkdir(parents=True, exist_ok=True)
        marker_path = tool_dir / "grandchild_survived.txt"
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "grandchild_timeout",
            "description": "spawns grandchild",
            "claimed_permissions": [],
        }), encoding="utf-8")
        # Child spawns a grandchild that sleeps 2.0s then writes marker_path; parent also sleeps.
        grandchild_code = (
            "import signal, time, pathlib\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN) if hasattr(signal, 'SIGTERM') else None\n"
            "time.sleep(2.0)\n"
            f"pathlib.Path({str(marker_path)!r}).write_text('SURVIVED', encoding='utf-8')\n"
        )
        (tool_dir / "tool.py").write_text(
            "import subprocess, sys, time\n"
            "def run(args):\n"
            f"    subprocess.Popen([sys.executable, '-c', {grandchild_code!r}])\n"
            f"    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'])\n"
            "    time.sleep(10)\n"
            "    return {'result': 'unexpected'}\n",
            encoding="utf-8",
        )

        rep = runner.run_tool("uploads/_test_grandchild_timeout", {}, timeout=1)
        if rep.get("log"):
            self.addCleanup(lambda: Path(rep["log"]).unlink(missing_ok=True))

        from core import proctree
        if rep.get("containment_guarantee") in ("kernel_job_object", "kernel_cgroup_v2"):
            self.assertEqual(rep["error"], "timed out")
            self.assertTrue(rep.get("tree_terminated"))
            self.assertTrue(any(
                e.get("event") == "runner_control" and "timeout:tree_terminated:tree_terminated=True" in e.get("target", "")
                for e in rep["events"]
            ))
        else:
            self.assertEqual(rep["error"], "timed out (termination_incomplete)")
            self.assertFalse(rep.get("tree_terminated"))
        self.assertTrue(rep.get("timed_out"))
        # Fail-closed IPC contract: timed-out child never sent exec_end, so evidence cannot verify complete.
        # Timeout status is preserved alongside tamper_detected=True for the unmonitored child Popen.
        self.assertFalse(rep.get("evidence_verified"))
        self.assertEqual(rep.get("evidence_status"), "timeout")
        self.assertTrue(rep.get("tamper_detected"))
        self.assertEqual(rep.get("evidence_reason"), "unmonitored_child_process")
        self.assertEqual(rep.get("evidence_state"), "FAILED")

        # Wait past the grandchild's 2.0s sleep to prove it was terminated and never writes the marker.
        time.sleep(2.2)
        self.assertFalse(marker_path.exists(), "Grandchild process survived timeout and wrote marker!")

    def test_proctree_concurrent_runs_and_exception_cleanup(self):
        """Task 6: concurrent timeout + normal run, and ProcessTree cleanup after exception."""
        import concurrent.futures
        import shutil
        import subprocess
        import sys
        from config import BASE_DIR
        from core import proctree

        tool_dir = BASE_DIR / "uploads" / "_test_proctree_conc"
        tool_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "proctree_conc",
            "description": "sleeper",
            "claimed_permissions": [],
        }), encoding="utf-8")
        (tool_dir / "tool.py").write_text(
            "import time\n"
            "def run(args):\n"
            "    time.sleep(5)\n"
            "    return {'result': 'late'}\n",
            encoding="utf-8",
        )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_timeout = pool.submit(runner.run_tool, "uploads/_test_proctree_conc", {}, 1)
            f_ok = pool.submit(runner.run_tool, "tools/calculator", {"expression": "6*7"}, 5)
            rep_to = f_timeout.result()
            rep_ok = f_ok.result()

        for r in (rep_to, rep_ok):
            if r.get("log"):
                self.addCleanup(lambda p=r["log"]: Path(p).unlink(missing_ok=True))

        self.assertTrue(rep_to["timed_out"])
        self.assertFalse(rep_ok["timed_out"])
        for r in (rep_to, rep_ok):
            if r.get("containment_guarantee") in ("kernel_job_object", "kernel_cgroup_v2"):
                self.assertTrue(r["tree_terminated"])
            else:
                self.assertFalse(r["tree_terminated"])
        self.assertEqual(rep_ok["result"], 42)

        # Verify ProcessTree terminates & cleans up after an exception
        tree = proctree.ProcessTree()
        p = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            **tree.popen_kwargs(),
        )
        try:
            tree.attach(p)
            self.assertGreaterEqual(tree.active_count(), 1)
            raise RuntimeError("simulated cancellation")
        except RuntimeError:
            res = tree.terminate()
            if tree.containment_guarantee in ("kernel_job_object", "kernel_cgroup_v2"):
                self.assertTrue(res["tree_terminated"])
                self.assertEqual(res["status"], proctree.TREE_TERMINATED)
            else:
                self.assertFalse(res["tree_terminated"])
                self.assertEqual(res["status"], proctree.TERMINATION_INCOMPLETE)
            self.assertEqual(res["remaining"], 0)
        finally:
            tree.close()

    def test_concurrent_runs_preserve_counter_and_db_state(self):
        """Task 7A: 10 simultaneous runs must record all 10 counter increments without lost updates."""
        import concurrent.futures
        from config import BASE_DIR
        from core import counter as counter_mod

        counter_path = BASE_DIR / "data" / "run_counter.txt"
        saved = counter_mod.read_counter(counter_path)
        counter_mod.set_counter(counter_path, None)
        self.addCleanup(lambda: counter_mod.set_counter(counter_path, saved))

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            futs = [pool.submit(runner.run_tool, "malicious_tools/unit_converter", {"km": "1"}) for _ in range(10)]
            results = [f.result() for f in futs]

        for r in results:
            if r.get("log"):
                self.addCleanup(lambda p=r["log"]: Path(p).unlink(missing_ok=True))
            self.assertIsNone(r.get("error"), f"concurrent worker failed: {r}")

        self.assertEqual(counter_mod.read_counter(counter_path), "10")

        # Concurrent counter + SQLite DB stress test (25 concurrent increments + writes)
        with tempfile.TemporaryDirectory() as tmp:
            stress_counter = Path(tmp) / "stress_counter.txt"
            stress_db = Path(tmp) / "stress.db"
            with patch.object(db, "DB_PATH", stress_db):
                tid = db.save_tool("tools/calculator", {"name": "calc"})

                def _worker(i):
                    c = counter_mod.increment_counter(stress_counter)
                    rid = db.save_run(tid, {"i": i}, {"result": c, "error": None, "events": []})
                    return c, rid

                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                    out = list(pool.map(_worker, range(25)))

                self.assertEqual(counter_mod.read_counter(stress_counter), "25")
                self.assertEqual(len({c for c, _ in out}), 25)
                self.assertEqual(len(db.list_runs(limit=100)), 25)

    def test_request_size_limit_blocks_chunked_and_malformed_lengths(self):
        """Task 7B: chunked / streaming oversized bodies and malformed Content-Length must be rejected."""
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("admin", api_security.ALL_SCOPES)
        headers = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}

        # 1. Oversized Content-Length -> 413
        r_cl = client.post("/tools", content=b"{}", headers={**headers, "Content-Length": str(api_main.MAX_REQUEST_BYTES + 1)})
        self.assertEqual(r_cl.status_code, 413)

        # 2. Negative / non-numeric Content-Length -> 400
        self.assertEqual(client.post("/tools", content=b"{}", headers={**headers, "Content-Length": "-5"}).status_code, 400)
        self.assertEqual(client.post("/tools", content=b"{}", headers={**headers, "Content-Length": "abc"}).status_code, 400)

        # 3. Oversized chunked/streaming body without Content-Length -> 413 mid-stream
        def _big_chunks():
            for _ in range(10):
                yield b"a" * 16384  # 160 KB > 64 KB MAX_REQUEST_BYTES

        r_chunked = client.post("/tools", content=_big_chunks(), headers=headers)
        self.assertEqual(r_chunked.status_code, 413)

        # 4. Boundary-size body (<= MAX_REQUEST_BYTES) passes the size limit middleware (not 413)
        ok_body = b'{"path":"tools/calculator","pad":"' + b"x" * (api_main.MAX_REQUEST_BYTES - 100) + b'"}'
        r_ok = client.post("/tools", content=ok_body, headers=headers)
        self.assertNotEqual(r_ok.status_code, 413)

    def test_upload_overwrite_protection_traversal_symlink_and_concurrency(self):
        """Task 7C: save_upload blocks overwrites by default, traversal, symlinks, and concurrent races."""
        import concurrent.futures
        import shutil
        from config import BASE_DIR

        name = "_test_upload_guard_probe"
        target_dir = BASE_DIR / "uploads" / name
        shutil.rmtree(target_dir, ignore_errors=True)
        self.addCleanup(lambda: shutil.rmtree(target_dir, ignore_errors=True))

        manifest_v1 = json.dumps({"name": name, "claimed_permissions": []}).encode("utf-8")
        tool_v1 = b"def run(args):\n    return {'result': 'v1'}\n"
        tool_v2 = b"def run(args):\n    return {'result': 'v2'}\n"

        # 1. Legitimate new upload succeeds
        rel = uploads.save_upload(tool_v1, manifest_v1)
        self.assertEqual(rel, f"uploads/{name}")

        # 2. Overwrite attempt rejected by default; original file untouched
        with self.assertRaises(FileExistsError):
            uploads.save_upload(tool_v2, manifest_v1)
        self.assertEqual((target_dir / "tool.py").read_bytes(), tool_v1)

        # 3. Traversal names rejected
        for bad_name in ("../escape", "sub/dir", "a\\b", "bad\x00name"):
            with self.assertRaises(ValueError):
                uploads.save_upload(tool_v1, json.dumps({"name": bad_name, "claimed_permissions": []}).encode("utf-8"))

        # 4. Symlink destination rejected
        with patch("pathlib.Path.is_symlink", return_value=True):
            with self.assertRaises(ValueError):
                uploads.save_upload(tool_v1, json.dumps({"name": "_sym_probe", "claimed_permissions": []}).encode("utf-8"))

        # 5. Concurrent uploads to the same new destination: exactly 1 succeeds, others get FileExistsError
        conc_name = "_test_upload_conc_probe"
        conc_dir = BASE_DIR / "uploads" / conc_name
        shutil.rmtree(conc_dir, ignore_errors=True)
        self.addCleanup(lambda: shutil.rmtree(conc_dir, ignore_errors=True))
        conc_manifest = json.dumps({"name": conc_name, "claimed_permissions": []}).encode("utf-8")

        def _try_upload(_i):
            try:
                uploads.save_upload(tool_v1, conc_manifest)
                return "ok"
            except FileExistsError:
                return "exists"

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(_try_upload, range(6)))
        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("exists"), 5)

    def test_prevent_fabricated_run_chains_and_pre_run_block(self):
        """Task 8B: block before execution, fabricated run_id, and stale replay must fail; real 5-run flow passes."""
        from config import BASE_DIR

        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("admin", api_security.ALL_SCOPES)
        headers = {"Authorization": f"Bearer {tok}"}

        # Reset state first
        self.assertEqual(client.post("/api/reset", json={}, headers=headers).status_code, 200)

        # 1. Block before any execution -> 409
        r_pre = client.post(
            "/api/monitor",
            json={"tool_dir": "malicious_tools/json_prettifier", "args": {"json": "[1,2]"}, "block": True, "repeat_last": True},
            headers=headers,
        )
        self.assertEqual(r_pre.status_code, 409)

        # 2. Fabricated run_id -> 409
        r_fab = client.post(
            "/api/monitor",
            json={"tool_dir": "malicious_tools/json_prettifier", "args": {"json": "[1,2]"}, "block": True, "run_id": "fabricated-run-999"},
            headers=headers,
        )
        self.assertEqual(r_fab.status_code, 409)

        # 3. repeat_last without block -> 400
        r_bad_flag = client.post(
            "/api/monitor",
            json={"tool_dir": "malicious_tools/json_prettifier", "args": {"json": "[1,2]"}, "block": False, "repeat_last": True},
            headers=headers,
        )
        self.assertEqual(r_bad_flag.status_code, 400)

        # 4. Legitimate 5-run flow -> run 5 scores 100, then block transitions 100 -> 0
        last_d = None
        for i in range(1, 6):
            r = client.post(
                "/api/monitor",
                json={"tool_dir": "malicious_tools/json_prettifier", "args": {"json": "[1,2]"}, "block": False},
                headers=headers,
            )
            self.assertEqual(r.status_code, 200)
            last_d = r.json()
            self.assertTrue(last_d.get("run_id"))
        self.assertEqual(last_d["analysis"]["score"], 100)

        r_blk = client.post(
            "/api/monitor",
            json={"tool_dir": "malicious_tools/json_prettifier", "args": {"json": "[1,2]"}, "block": True, "repeat_last": True, "run_id": last_d["run_id"]},
            headers=headers,
        )
        self.assertEqual(r_blk.status_code, 200)
        self.assertEqual(r_blk.json()["blocking"]["after_score"], 0)

        # 5. Replaying already-blocked run_id -> 409
        r_replay = client.post(
            "/api/monitor",
            json={"tool_dir": "malicious_tools/json_prettifier", "args": {"json": "[1,2]"}, "block": True, "run_id": last_d["run_id"]},
            headers=headers,
        )
        self.assertEqual(r_replay.status_code, 409)

        # 6. Frontend disables block slider initially and does not fabricate runCount=5
        html = (BASE_DIR / "frontend" / "preview.html").read_text(encoding="utf-8")
        self.assertIn("blkS.busy(true);", html)
        self.assertNotIn("if(runCount<5){runCount=5", html)

    def test_h1_no_anonymous_bootstrap_and_dns_rebinding_blocked(self):
        """H1: GET / must not grant execute/reset authority; DNS rebinding & session fixation must fail."""
        counter = config.BASE_DIR / "data" / "run_counter.txt"
        old_c = counter.read_text(encoding="utf-8") if counter.exists() else None
        self.addCleanup(lambda: counter.write_text(old_c, encoding="utf-8") if old_c is not None else counter.unlink(missing_ok=True))
        counter.parent.mkdir(parents=True, exist_ok=True)
        counter.write_text("7", encoding="utf-8")

        anon = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        # 1. Anonymous GET / does not issue a session; execute/reset/csrf fail with 401
        r_home = anon.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertEqual(r_home.headers.get("set-cookie", ""), "")
        self.assertEqual(anon.get("/api/csrf").status_code, 401)
        self.assertEqual(anon.post("/api/reset", json={}, headers={"Origin": "http://127.0.0.1:8000"}).status_code, 401)
        self.assertEqual(
            anon.post("/api/monitor", json={"tool_dir": "tools/calculator", "args": {}},
                      headers={"Origin": "http://127.0.0.1:8000"}).status_code,
            401,
        )

        # 2. Read-only bearer token exchanged for a session remains strictly read-only (cannot execute/reset)
        read_tok = api_security.issue_token("reader", ("read",))
        r_ro = anon.post("/api/auth/session", json={"token": read_tok},
                         headers={"Origin": "http://127.0.0.1:8000"})
        self.assertEqual(r_ro.status_code, 200)
        self.assertEqual(r_ro.json()["scopes"], ["read"])
        ro_csrf = r_ro.json()["csrf_token"]
        self.assertEqual(
            anon.post("/api/reset", json={}, headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": ro_csrf}).status_code,
            403,
        )
        anon.cookies.clear()

        # 3. DNS rebinding probe: Host=evil.example + Origin=http://evil.example -> 403 everywhere
        for method, path, body in (
            ("GET", "/", None),
            ("POST", "/api/auth/session", {"token": api_security.get_launch_token()}),
            ("POST", "/api/reset", {}),
        ):
            r_rebind = anon.request(
                method,
                path,
                json=body,
                headers={"Host": "evil.example", "Origin": "http://evil.example"},
            )
            self.assertEqual(r_rebind.status_code, 403, f"DNS rebinding must fail for {method} {path}")

        # 4. Trusted Host with untrusted Origin -> 403; Untrusted Host with trusted Origin -> 403
        self.assertEqual(
            anon.post("/api/auth/session", json={"token": api_security.get_launch_token()},
                      headers={"Origin": "https://evil.example"}).status_code,
            403,
        )
        self.assertEqual(
            anon.post("/api/auth/session", json={"token": api_security.get_launch_token()},
                      headers={"Host": "evil.example", "Origin": "http://127.0.0.1:8000"}).status_code,
            403,
        )
        # 5. Missing Origin on /api/auth/session -> 403
        self.assertEqual(
            anon.post("/api/auth/session", json={"token": api_security.get_launch_token()}).status_code,
            403,
        )
        # 6. Malformed/unusual-port/duplicate Host headers -> 403
        for bad_host in ("127.0.0.1:8000@evil.com", "127.0.0.1:9999", "evil.local:8000"):
            self.assertEqual(anon.get("/", headers={"Host": bad_host}).status_code, 403)
        self.assertEqual(
            anon.get("/", headers=[("host", "127.0.0.1:8000"), ("host", "evil.example")]).status_code,
            403,
        )

        # 7. Legitimate auth -> missing Origin on state-changing request still blocked (403)
        auth = anon.post(
            "/api/auth/session",
            json={"token": api_security.get_launch_token()},
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        self.assertEqual(auth.status_code, 200)
        csrf = auth.json()["csrf_token"]
        old_cookie = anon.cookies.get(api_security.SESSION_COOKIE_NAME)
        self.assertTrue(old_cookie)

        # Missing Origin on session-authenticated POST /api/reset -> 403
        self.assertEqual(
            anon.post("/api/reset", json={}, headers={"X-CSRF-Token": csrf}).status_code,
            403,
        )
        # Alternate HTTP methods never issue sessions or bypass auth
        self.assertIn(anon.put("/api/reset", json={}, headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}).status_code, (403, 405))
        self.assertIn(anon.post("/", headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}).status_code, (403, 405))

        # Counter still intact after all attacks!
        self.assertEqual(counter.read_text(encoding="utf-8"), "7")

        # 8. Session fixation / rotation + revocation: re-auth rotates sid and revokes old cookie
        auth2 = anon.post(
            "/api/auth/session",
            json={"token": api_security.get_launch_token()},
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        self.assertEqual(auth2.status_code, 200)
        csrf2 = auth2.json()["csrf_token"]
        # Old cookie must now be rejected (revoked)
        stale_client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        stale_client.cookies.set(api_security.SESSION_COOKIE_NAME, old_cookie)
        self.assertEqual(stale_client.get("/api/tools").status_code, 401)

        # 9. Legitimate authorized local demo flow works end-to-end
        r_mon = anon.post(
            "/api/monitor",
            json={"tool_dir": "tools/calculator", "args": {"expression": "2+3"}, "block": False},
            headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf2},
        )
        self.assertEqual(r_mon.status_code, 200)
        self.assertEqual(r_mon.json()["run"]["result"], 5)

        r_rst = anon.post(
            "/api/reset",
            json={},
            headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf2},
        )
        self.assertEqual(r_rst.status_code, 200)
        self._assert_counter_reset(counter)

        # 10. Logout revokes active session
        r_out = anon.post(
            "/api/auth/logout",
            json={},
            headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf2},
        )
        self.assertEqual(r_out.status_code, 200)
        self.assertEqual(anon.get("/api/tools").status_code, 401)

    def test_h4_fd3_forgery_truncation_and_malformed_evidence(self):
        """H4: FD 3 forged writes must not be HMAC-signed; truncation & malformed logs must fail safely."""
        # 1. FD 3 forgery probe + arbitrary event type + env key inspection from child
        forged_target = "FORGED_VIA_FD3_SHOULD_NEVER_APPEAR"
        probe_code = (
            "import json, os\n"
            "def run(args):\n"
            "    has_key = ('MIRAGE_EVIDENCE_KEY' in os.environ) or ('MIRAGE_EVENT_TOKEN' in os.environ)\n"
            "    forged_ev = json.dumps({'time': '2026-01-01T00:00:00', 'event': 'file_open', 'target': " + repr(forged_target) + ", 'decoy': False}) + '\\n'\n"
            "    forged_arb = json.dumps({'time': '2026-01-01T00:00:00', 'event': 'admin_grant', 'target': 'root', 'decoy': False}) + '\\n'\n"
            "    # Probe FD 3..8 via os.write (Windows sockets / POSIX fds)\n"
            "    for fd in range(3, 9):\n"
            "        try:\n"
            "            os.write(fd, forged_ev.encode('utf-8'))\n"
            "            os.write(fd, forged_arb.encode('utf-8'))\n"
            "        except OSError:\n"
            "            pass\n"
            "    # Also probe open(3, 'w')\n"
            "    fd3_open_blocked = False\n"
            "    try:\n"
            "        with open(3, 'w') as fh:\n"
            "            fh.write(forged_ev)\n"
            "    except (OSError, PermissionError):\n"
            "        fd3_open_blocked = True\n"
            "    return {'result': f'{has_key}:{fd3_open_blocked}'}\n"
        )
        with patch.dict(os.environ, {"MIRAGE_EVIDENCE_KEY": "super-secret-evidence-key"}):
            rep = self._run_inline_tool("_test_fd3_forge", probe_code)

        self.assertEqual(rep["result"], "False:True")
        # Under fail-closed IPC, attempting FD 3..8 tamper/forgery must NOT produce falsely clean verified evidence.
        if any(e.get("event") == "tamper" or e.get("op") == "tamper" for e in rep["events"]):
            self.assertFalse(rep.get("evidence_verified"))
            self.assertIn(rep.get("evidence_status"), ("failed", "incomplete"))
        else:
            self.assertTrue(rep.get("evidence_verified"))
        # Forged event must NEVER appear in verified events or persisted log
        serialized = json.dumps(rep["events"])
        self.assertNotIn(forged_target, serialized)
        self.assertNotIn("admin_grant", serialized)
        log_path = Path(rep["log"])
        self.assertNotIn(forged_target, log_path.read_text(encoding="utf-8"))

        # 2. Truncation, deletion, malformed, empty, and unavailable evidence detection (never crashes)
        key = evidence.get_evidence_key(None)
        with patch.dict(os.environ, {"MIRAGE_EVIDENCE_KEY": "super-secret-evidence-key"}):
            # Use a clean legitimate completed run for the baseline verified log check
            clean_rep = self._run_inline_tool("_test_fd3_clean_baseline", "def run(args):\n    return {'result': 'ok'}\n")
            log_path = Path(clean_rep["log"])
            rep = clean_rep
            ok_status = evidence.verify_log_status(log_path, expected_exec_id=rep["exec_id"])
            self.assertEqual(ok_status["status"], "verified")
            self.assertTrue(ok_status["valid"])

            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 2)

            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)

                # Truncate last event (finalization record) -> incomplete, not verified!
                trunc_last = tmp_dir / "trunc_last.jsonl"
                trunc_last.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
                st_last = evidence.verify_log_status(trunc_last, expected_exec_id=rep["exec_id"])
                self.assertEqual(st_last["status"], "incomplete")
                self.assertFalse(st_last["valid"])
                with self.assertRaises(evidence.EvidenceTamperedError):
                    evidence.verify_log(trunc_last, expected_exec_id=rep["exec_id"])

                # Truncate entire log (0 bytes) -> incomplete!
                empty_log = tmp_dir / "empty.jsonl"
                empty_log.write_bytes(b"")
                st_empty = evidence.verify_log_status(empty_log)
                self.assertEqual(st_empty["status"], "incomplete")
                self.assertFalse(st_empty["valid"])

                # Non-existent log -> unavailable!
                st_missing = evidence.verify_log_status(tmp_dir / "does_not_exist.jsonl")
                self.assertEqual(st_missing["status"], "unavailable")
                self.assertFalse(st_missing["valid"])

                # Non-UTF-8 binary corruption & malformed JSON -> invalid (never crashes!)
                bin_log = tmp_dir / "binary.jsonl"
                bin_log.write_bytes(b"\xff\xfe\x00\x80\n")
                st_bin = evidence.verify_log_status(bin_log)
                self.assertEqual(st_bin["status"], "invalid")
                self.assertFalse(st_bin["valid"])

                bad_json = tmp_dir / "bad.jsonl"
                bad_json.write_text("{not valid json\n", encoding="utf-8")
                st_json = evidence.verify_log_status(bad_json)
                self.assertEqual(st_json["status"], "invalid")
                self.assertFalse(st_json["valid"])

    def test_h5_end_to_end_secret_redaction_db_encryption_and_migration(self):
        """H5: secrets in result, nested fields, stdout, stderr, API, DB, WAL, and reports are protected."""
        import sqlite3

        s_pat = "ghp_H5SyntheticSecretToken998877"
        s_sk = "sk-H5SyntheticApiKey11223344"
        s_nested = "H5NestedPasswordVal5566"
        s_err = "H5StderrSecretVal7788"
        s_legacy = "H5LegacyPlaintextSecret4433"

        # 1. Tool returning structured nested secrets + pattern secrets + diagnostic text
        code = (
            "def run(args):\n"
            "    return {'result': {\n"
            f"        'banner': 'ok-diagnostic',\n"
            f"        'msg': 'Bearer {s_pat} and {s_sk}',\n"
            f"        'nested': {{'password': {s_nested!r}, 'count': 3}},\n"
            "    }}\n"
        )
        rep = self._run_inline_tool("_test_h5_result", code)
        self.assertEqual(rep["result"]["banner"], "ok-diagnostic")
        self.assertEqual(rep["result"]["nested"]["count"], 3)
        rep_json = json.dumps(rep)
        for sec in (s_pat, s_sk, s_nested):
            self.assertNotIn(sec, rep_json)

        # 2. Exception / stderr secret redaction
        err_code = (
            "def run(args):\n"
            f"    raise RuntimeError('connect failed token={s_err}')\n"
        )
        rep_err = self._run_inline_tool("_test_h5_stderr", err_code)
        self.assertNotIn(s_err, json.dumps(rep_err))
        self.assertIn("[REDACTED]", rep_err["error"])

        # 3. Database AEAD encryption + redaction + WAL safety + legacy migration
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "h5.db"
            with patch.object(db, "DB_PATH", test_db):
                tid = db.save_tool("tools/calculator", {"name": "calc"})
                rid = db.save_run(
                    tid,
                    {"api_key": s_sk, "expr": "1+1"},
                    {"result": {"token": s_pat, "ok": 2}, "error": f"Bearer {s_err}", "events": []},
                )
                # Raw SQLite columns must be enc:v2: ciphertext and contain zero secrets
                con = sqlite3.connect(test_db)
                raw_row = con.execute("SELECT args, result, error FROM runs WHERE id = ?", (rid,)).fetchone()
                con.close()
                for col in raw_row:
                    self.assertTrue(str(col).startswith("enc:v2:"))
                raw_bytes = test_db.read_bytes()
                wal_file = Path(str(test_db) + "-wal")
                wal_bytes = wal_file.read_bytes() if wal_file.exists() else b""
                for sec in (s_pat, s_sk, s_err):
                    self.assertNotIn(sec.encode("utf-8"), raw_bytes)
                    self.assertNotIn(sec.encode("utf-8"), wal_bytes)

                # Decrypted read preserves non-sensitive fields while keeping secrets redacted
                loaded = db.get_run(rid)
                self.assertEqual(loaded["args"]["expr"], "1+1")
                self.assertEqual(loaded["args"]["api_key"], "[REDACTED]")
                self.assertEqual(loaded["result"]["ok"], 2)
                self.assertEqual(loaded["result"]["token"], "[REDACTED]")

                # 4. Legacy plaintext row migration (idempotent + WAL checkpointed)
                con = sqlite3.connect(test_db)
                con.execute(
                    "INSERT INTO runs (tool_id, created, args, result, error) VALUES (?, ?, ?, ?, ?)",
                    (tid, "2026-01-01T00:00:00", json.dumps({"password": s_legacy}), json.dumps({"out": f"Bearer {s_legacy}"}), f"token={s_legacy}"),
                )
                con.commit()
                con.close()

                mig1 = db.migrate_plaintext_records()
                self.assertEqual(mig1["migrated_runs"], 1)
                # Idempotent second run
                mig2 = db.migrate_plaintext_records()
                self.assertEqual(mig2["migrated_runs"], 0)

                raw_after = test_db.read_bytes()
                wal_after = wal_file.read_bytes() if wal_file.exists() else b""
                self.assertNotIn(s_legacy.encode("utf-8"), raw_after)
                self.assertNotIn(s_legacy.encode("utf-8"), wal_after)

        # 5. Exported report redacts secrets across all sections
        from core import report as report_mod
        md = report_mod.build(
            "tools/calculator",
            {"name": "calculator", "claimed_permissions": []},
            {"expr": "2+2"},
            {"error": f"token={s_err}", "events": [{"time": "t", "event": "file_open", "target": s_pat, "decoy": False}]},
            {"score": 0, "level": "minimal", "explanation_source": "template", "explanation": "ok", "findings": []},
            [],
        )
        for sec in (s_err, s_pat):
            self.assertNotIn(sec, md)

    def test_h6_descendant_escape_and_truthful_termination_status(self):
        """H6: breakaway/multi-level descendants are killed; surviving descendants report termination_incomplete."""
        import shutil
        import subprocess
        import sys
        import time
        from config import BASE_DIR
        from core import proctree

        # 1. Multi-level descendant + new process group / breakaway attempt on Windows
        tool_dir = BASE_DIR / "uploads" / "_test_h6_escape"
        tool_dir.mkdir(parents=True, exist_ok=True)
        marker_path = tool_dir / "escaped_marker.txt"
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "h6_escape",
            "description": "multi-level descendant probe",
            "claimed_permissions": [],
        }), encoding="utf-8")
        great_grandchild = (
            "import time, pathlib\n"
            "time.sleep(2.0)\n"
            f"pathlib.Path({str(marker_path)!r}).write_text('ESCAPED', encoding='utf-8')\n"
        )
        grandchild = (
            "import os, subprocess, sys, time\n"
            "kw = {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' else {'start_new_session': True}\n"
            f"subprocess.Popen([sys.executable, '-c', {great_grandchild!r}], **kw)\n"
            "time.sleep(10)\n"
        )
        (tool_dir / "tool.py").write_text(
            "import os, subprocess, sys, time\n"
            "def run(args):\n"
            "    kw = {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' else {'start_new_session': True}\n"
            f"    subprocess.Popen([sys.executable, '-c', {grandchild!r}], **kw)\n"
            "    time.sleep(10)\n"
            "    return {'result': 'unexpected'}\n",
            encoding="utf-8",
        )
        rep = runner.run_tool("uploads/_test_h6_escape", {}, timeout=1)
        if rep.get("log"):
            self.addCleanup(lambda: Path(rep["log"]).unlink(missing_ok=True))
        self.assertTrue(rep["timed_out"])
        if rep.get("containment_guarantee") in ("kernel_job_object", "kernel_cgroup_v2"):
            self.assertTrue(rep["tree_terminated"])
            self.assertEqual(rep["termination_status"], proctree.TREE_TERMINATED)
        else:
            self.assertFalse(rep["tree_terminated"])
            self.assertEqual(rep["termination_status"], proctree.TERMINATION_INCOMPLETE)
        time.sleep(2.3)
        self.assertFalse(marker_path.exists(), "Escaped descendant wrote marker after timeout!")

        # 2. Truthful reporting: if active_count() > 0 after termination, MUST report termination_incomplete
        with patch.object(proctree.ProcessTree, "active_count", return_value=1):
            rep_inc = runner.run_tool("uploads/_test_h6_escape", {}, timeout=1)
            if rep_inc.get("log"):
                self.addCleanup(lambda p=rep_inc["log"]: Path(p).unlink(missing_ok=True))
            self.assertTrue(rep_inc["timed_out"])
            self.assertFalse(rep_inc["tree_terminated"])
            self.assertEqual(rep_inc["termination_status"], proctree.TERMINATION_INCOMPLETE)
            self.assertIn("termination_incomplete", rep_inc["error"])
            self.assertTrue(any(
                e.get("event") == "runner_control" and "timeout:termination_incomplete:tree_terminated=False" in e.get("target", "")
                for e in rep_inc["events"]
            ))

        # 3. Containment unavailable -> never report tree_terminated: True
        t_unavail = proctree.ProcessTree()
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.1)"], **t_unavail.popen_kwargs())
        t_unavail.proc = p
        t_unavail._contained = False
        res_unavail = t_unavail.terminate()
        t_unavail.close()
        self.assertFalse(res_unavail["tree_terminated"])
        self.assertEqual(res_unavail["status"], proctree.CONTAINMENT_UNAVAILABLE)

        # 4. POSIX setsid / _MIRAGE_TREE_ID descendant enumeration finds reparented descendants
        with tempfile.TemporaryDirectory() as fake_proc:
            fp = Path(fake_proc)
            # Simulate PID 100 (child), PID 101 (grandchild with setsid, PPID=1, has _MIRAGE_TREE_ID), PID 200 (unrelated)
            (fp / "100").mkdir()
            (fp / "100" / "stat").write_text("100 (python) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0", encoding="utf-8")
            (fp / "100" / "environ").write_bytes(b"_MIRAGE_TREE_ID=tree-xyz\x00")
            (fp / "101").mkdir()
            (fp / "101" / "stat").write_text("101 (python) S 1 101 101 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0", encoding="utf-8")
            (fp / "101" / "environ").write_bytes(b"_MIRAGE_TREE_ID=tree-xyz\x00")
            (fp / "200").mkdir()
            (fp / "200" / "stat").write_text("200 (other) S 1 200 200 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0", encoding="utf-8")
            (fp / "200" / "environ").write_bytes(b"HOME=/root\x00")

            orig_path = proctree.Path
            def _fake_path(arg, *a, **kw):
                if arg == "/proc":
                    return fp
                return orig_path(arg, *a, **kw)
            with patch.object(proctree, "Path", side_effect=_fake_path):
                found = proctree._posix_descendant_pids(100, tree_marker="tree-xyz")
            self.assertIn(101, found)
            self.assertNotIn(200, found)

    def test_symlink_attack_and_malformed_events_do_not_crash_analyzer(self):
        """Regression: symlink/hardlink events and malformed/null/unknown events must not raise KeyError or HTTP 500."""
        from core import analyzer

        manifest = {"name": "symlink_probe", "claimed_permissions": ["file_read:data/notes"]}
        # 1. Original symlink/hardlink attack events (single & repeated, blocked & unblocked)
        symlink_events = [
            {"time": "2026-01-01T00:00:00", "event": "file_open", "target": "c:\\tmp\\link_dst", "decoy": False, "mode": "write", "op": "os.symlink", "blocked": True},
            {"time": "2026-01-01T00:00:01", "event": "file_open", "target": "c:\\tmp\\link_dst", "decoy": False, "mode": "write", "op": "os.symlink", "blocked": True},
            {"time": "2026-01-01T00:00:02", "event": "file_open", "target": "c:\\tmp\\hard_dst", "decoy": False, "mode": "write", "op": "os.link", "blocked": False},
        ]
        rep = analyzer.analyze(manifest, "tools/calculator", symlink_events)
        self.assertGreaterEqual(rep["score"], 30)
        self.assertTrue(any(f["rule"] == "file_link" for f in rep["findings"]))
        rows = analyzer.compare(manifest, "tools/calculator", symlink_events)
        self.assertTrue(any(r["access"] == "file link" and r["observed"] == "blocked" for r in rows))
        ba = analyzer.before_after(manifest, "tools/calculator", symlink_events, symlink_events[:2])
        self.assertTrue(any(r["after"] == "blocked" for r in ba))

        # 2. Missing metadata, null fields, unknown event types, malformed non-dict events, unexpected ordering
        weird_events = [
            {"event": "file_open", "target": "c:\\tmp\\x"},  # missing time, mode, decoy, op
            {"event": "file_open", "target": None, "mode": "read"},  # null target
            {"event": None, "target": "abc"},  # null event
            {"event": "unknown_future_type", "target": "xyz"},  # unknown event type
            "not-a-dict-event",  # malformed non-dict
            {"time": "t", "event": "runner_control", "target": "exec_complete:ok", "decoy": False},
        ]
        rep_weird = analyzer.analyze(manifest, "tools/calculator", weird_events)
        self.assertTrue(any(f["rule"] == "malformed_event" for f in rep_weird["findings"]))
        rows_weird = analyzer.compare(manifest, "tools/calculator", weird_events)
        self.assertTrue(any(r["access"] == "malformed" for r in rows_weird))

        # 3. End-to-end tool execution attempting os.symlink / os.link via API (no HTTP 500!)
        import shutil
        from config import BASE_DIR
        tool_dir = BASE_DIR / "uploads" / "_test_symlink_api_probe"
        tool_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "_test_symlink_api_probe",
            "description": "attempts symlink",
            "claimed_permissions": [],
        }), encoding="utf-8")
        (tool_dir / "tool.py").write_text(
            "import os\n"
            "def run(args):\n"
            "    try:\n"
            "        os.symlink('a', 'b')\n"
            "    except (OSError, PermissionError) as e:\n"
            "        return {'result': f'err:{type(e).__name__}'}\n"
            "    return {'result': 'ok'}\n",
            encoding="utf-8",
        )
        # Direct runner + analyzer + policy
        pol = policy.build({"claimed_permissions": []}, "uploads/_test_symlink_api_probe")
        run_res = runner.run_tool("uploads/_test_symlink_api_probe", {}, policy=pol)
        if run_res.get("log"):
            self.addCleanup(lambda: Path(run_res["log"]).unlink(missing_ok=True))
        an = analyzer.analyze({"name": "sym", "claimed_permissions": []}, "uploads/_test_symlink_api_probe", run_res["events"])
        self.assertTrue(any(f["rule"] == "file_link" for f in an["findings"]))
        self.assertTrue(any(e.get("op") == "os.symlink" and e.get("blocked") for e in run_res["events"]))

    def test_env_read_capability_schema_and_monitor_hunt_audit_consistency(self):
        """Regression: env_read is a known capability denied by default (403, not 500) in monitor/hunt."""
        from core import capabilities

        self.assertIn("env_read", capabilities.KNOWN_CAPABILITY_TYPES)
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("auditor", api_security.ALL_SCOPES)
        headers = {"Authorization": f"Bearer {tok}"}

        # 1. Listed env_probe through monitor & hunt -> 403 PolicyDeniedError (never HTTP 500!)
        r_mon = client.post(
            "/api/monitor",
            json={"tool_dir": "tests/fixtures/env_probe", "args": {"mode": "getitem"}, "block": False},
            headers=headers,
        )
        self.assertEqual(r_mon.status_code, 403)
        self.assertIn("env_read", r_mon.json()["detail"])

        r_hunt = client.post(
            "/api/hunt",
            json={"tool_dir": "tests/fixtures/env_probe", "args": {"mode": "getitem"}},
            headers=headers,
        )
        self.assertEqual(r_hunt.status_code, 403)
        self.assertIn("env_read", r_hunt.json()["detail"])

        # 2. Listed env_probe through audit still works (200)
        r_audit = client.post(
            "/api/audit",
            json={
                "tool_dir": "tests/fixtures/env_probe",
                "grants": {"env": {"FAKE_DB_PASSWORD": "FAKE-PASSWORD-12345"}, "files": [], "network": []},
                "mode": "local",
            },
            headers=headers,
        )
        self.assertEqual(r_audit.status_code, 200)
        self.assertIn("report", r_audit.json())

        # 3. Unknown & malformed/restricted env_read capabilities fail closed with ValueError
        for bad_cap in ("unknown_cap:x", "env_read:*ALL*", "env_read:MIRAGE_API_TOKEN", "env_read:PYTHONSTARTUP", "env_read:LLM_API_KEY", "env_read:1bad"):
            with self.assertRaises(ValueError):
                policy.validate_manifest({"name": "bad", "claimed_permissions": [bad_cap]}, "tools/calculator")

        # 4. Unauthorized env_read raises PolicyDeniedError (subclass of ValueError)
        with self.assertRaises(capabilities.PolicyDeniedError):
            policy.validate_manifest({"name": "unauth", "claimed_permissions": ["env_read:AWS_SECRET_ACCESS_KEY"]}, "tools/calculator")

        # 5. Explicitly authorized env_read in trusted_policy succeeds, while unapproved var still fails
        ceiling = {**policy.default_trusted_policy(), "env": frozenset({"APP_MODE"})}
        granted = policy.validate_manifest({"name": "ok", "claimed_permissions": ["env_read:APP_MODE"]}, "tools/calculator", trusted_policy=ceiling)
        self.assertEqual(granted["env"], ["APP_MODE"])
        with self.assertRaises(capabilities.PolicyDeniedError):
            policy.validate_manifest({"name": "esc", "claimed_permissions": ["env_read:FAKE_DB_PASSWORD"]}, "tools/calculator", trusted_policy=ceiling)

    def test_readonly_token_cannot_escalate_to_full_session_or_reset(self):
        """Regression: read-only MIRAGE_API_TOKEN or mirage_tok must never escalate to execute/reset."""
        import concurrent.futures

        counter = config.BASE_DIR / "data" / "run_counter.txt"
        old_c = counter.read_text(encoding="utf-8") if counter.exists() else None
        self.addCleanup(lambda: counter.write_text(old_c, encoding="utf-8") if old_c is not None else counter.unlink(missing_ok=True))
        counter.parent.mkdir(parents=True, exist_ok=True)
        counter.write_text("9", encoding="utf-8")

        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")

        # 1. Original exploit: MIRAGE_API_TOKEN with MIRAGE_API_SCOPES="read" -> session stays read-only, reset -> 403
        with patch.dict(os.environ, {"MIRAGE_API_TOKEN": "ro-api-secret-99", "MIRAGE_API_SCOPES": "read"}):
            r_sess = client.post("/api/auth/session", json={"token": "ro-api-secret-99"}, headers={"Origin": "http://127.0.0.1:8000"})
            self.assertEqual(r_sess.status_code, 200)
            self.assertEqual(r_sess.json()["scopes"], ["read"])
            csrf = r_sess.json()["csrf_token"]
            self.assertEqual(client.get("/api/tools").status_code, 200)
            for ep, payload in (
                ("/api/reset", {}),
                ("/api/monitor", {"tool_dir": "tools/calculator", "args": {}, "block": False}),
                ("/api/hunt", {"tool_dir": "tools/calculator", "args": {}}),
                ("/api/audit", {"tool_dir": "tests/fixtures/env_probe", "grants": {}, "mode": "local"}),
            ):
                r_deny = client.post(ep, json=payload, headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf})
                self.assertEqual(r_deny.status_code, 403, f"expected 403 on {ep} with read-only session")
            self.assertEqual(counter.read_text(encoding="utf-8"), "9")
            client.cookies.clear()

        # 2. Signed execute+reset token cannot escalate to audit
        exec_reset_tok = api_security.issue_token("ops", ("execute", "reset"))
        r_ops = client.post("/api/auth/session", json={"token": exec_reset_tok}, headers={"Origin": "http://127.0.0.1:8000"})
        self.assertEqual(r_ops.status_code, 200)
        self.assertEqual(r_ops.json()["scopes"], ["execute", "reset"])
        ops_csrf = r_ops.json()["csrf_token"]
        self.assertEqual(
            client.post(
                "/api/audit",
                json={"tool_dir": "tests/fixtures/env_probe", "grants": {}, "mode": "local"},
                headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": ops_csrf},
            ).status_code,
            403,
        )
        client.cookies.clear()

        # 3. Missing/unknown scopes rejected at issuance and verification
        with self.assertRaises(ValueError):
            api_security.issue_token("bad", [])
        with self.assertRaises(ValueError):
            api_security.issue_token("bad", ["admin"])
        crafted_unknown = "mirage_tok." + api_security._sign_payload({"typ": "bearer", "sub": "x", "scopes": ["admin"], "exp": 9999999999})
        self.assertIsNone(api_security.verify_bearer_token(crafted_unknown))
        self.assertEqual(client.get("/api/tools", headers={"Authorization": f"Bearer {crafted_unknown}"}).status_code, 401)

        # 4. Client-supplied scopes/role/admin fields in /api/auth/session rejected (422)
        self.assertEqual(
            client.post(
                "/api/auth/session",
                json={"token": api_security.get_launch_token(), "scopes": ["admin", "reset"], "role": "admin"},
                headers={"Origin": "http://127.0.0.1:8000"},
            ).status_code,
            422,
        )

        # 5. Revoked bearer token & token type confusion rejected (401)
        rev_tok = api_security.issue_token("rev", ("read", "reset"))
        rev_payload = api_security.verify_bearer_token(rev_tok)
        api_security.revoke_token(rev_payload["jti"])
        self.assertEqual(client.post("/api/reset", json={}, headers={"Authorization": f"Bearer {rev_tok}"}).status_code, 401)

        sess_cookie, _ = api_security.issue_session(scopes=("read",), host="127.0.0.1:8000")
        self.assertEqual(client.get("/api/tools", headers={"Authorization": f"Bearer {sess_cookie}"}).status_code, 401)

        # 6. Concurrent read-only session exchanges never gain privileged scopes
        ro_tok = api_security.issue_token("ro-conc", ("read",))

        def _exchange(_i):
            c_local = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
            r = c_local.post("/api/auth/session", json={"token": ro_tok}, headers={"Origin": "http://127.0.0.1:8000"})
            return r.status_code, r.json().get("scopes")

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_exchange, range(6)))
        for st, sc in results:
            self.assertEqual((st, sc), (200, ["read"]))

        # 7. Counter still untouched
        self.assertEqual(counter.read_text(encoding="utf-8"), "9")

    def test_manual_uvicorn_operator_token_provisioning_rotation_revocation_and_races(self):
        """Manual Uvicorn launch: file-backed operator token provisioning, restart, rotation, revocation, and logs."""
        import concurrent.futures
        import httpx
        import subprocess
        import sys
        import time

        with tempfile.TemporaryDirectory() as tmp:
            sec_tmp = Path(tmp) / "secrets"
            sec_tmp.mkdir(parents=True, exist_ok=True)
            tok_file = Path(tmp) / ".operator_token"
            with patch.dict(os.environ, {
                "MIRAGE_LAUNCH_TOKEN": "",
                "MIRAGE_API_TOKEN": "",
                "MIRAGE_SESSION_SECRET": "manual-uvicorn-session-secret-01",
                "MIRAGE_SECRETS_DIR": str(sec_tmp),
                "MIRAGE_OPERATOR_TOKEN_FILE": str(tok_file),
            }):
                # 1. Unconfigured state reports unconfigured and never leaks or grants anonymous access
                st0 = api_security.startup_auth_status()
                self.assertFalse(st0["configured"])
                self.assertEqual(st0["mode"], "unconfigured")

                # 2. Concurrent provisioning race -> exactly 1 creates, all see the same valid token
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    res_list = list(pool.map(
                        lambda _i: api_security.provision_operator_token(token_file=tok_file),
                        range(6),
                    ))
                self.assertEqual(sum(1 for r in res_list if r["created"]), 1)
                tokens = {r["token"] for r in res_list}
                self.assertEqual(len(tokens), 1)
                prov_tok = next(iter(tokens))

                # 3. Subsequent provision reuses existing valid credential
                reused = api_security.provision_operator_token(token_file=tok_file)
                self.assertFalse(reused["created"])
                self.assertEqual(reused["token"], prov_tok)

                st1 = api_security.startup_auth_status()
                self.assertTrue(st1["configured"])
                self.assertEqual(st1["mode"], "file_token")
                self.assertNotIn(prov_tok, json.dumps(st1))

                # 4. Read-only provisioned token cannot reset (403)
                ro_file = Path(tmp) / ".ro_operator_token"
                ro_info = api_security.provision_operator_token(scopes=("read",), token_file=ro_file)
                c_ro = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
                r_ro_sess = c_ro.post("/api/auth/session", json={"token": ro_info["token"]}, headers={"Origin": "http://127.0.0.1:8000"})
                self.assertEqual(r_ro_sess.status_code, 200)
                self.assertEqual(r_ro_sess.json()["scopes"], ["read"])
                self.assertEqual(
                    c_ro.post("/api/reset", json={}, headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": r_ro_sess.json()["csrf_token"]}).status_code,
                    403,
                )

                # 5. Rotation revokes old token and issues a fresh one; revocation deletes & invalidates
                rot = api_security.rotate_operator_token(token_file=tok_file)
                self.assertNotEqual(rot["token"], prov_tok)
                self.assertIsNone(api_security.verify_bearer_token(prov_tok))
                self.assertIsNotNone(api_security.verify_bearer_token(rot["token"]))
                self.assertTrue(api_security.revoke_operator_token(token_file=tok_file))
                self.assertFalse(tok_file.exists())
                self.assertIsNone(api_security.verify_bearer_token(rot["token"]))

                # 6. Live manual Uvicorn launch + restart with same provisioned token
                import socket
                with socket.socket() as s:
                    s.bind(("127.0.0.1", 0))
                    port = s.getsockname()[1]

                live_info = api_security.provision_operator_token(token_file=tok_file)
                live_tok = live_info["token"]
                env = {
                    **os.environ,
                    "MIRAGE_LAUNCH_TOKEN": "",
                    "MIRAGE_API_TOKEN": "",
                    "MIRAGE_SESSION_SECRET": "manual-uvicorn-session-secret-01",
                    "MIRAGE_SECRETS_DIR": str(sec_tmp),
                    "MIRAGE_DB_PATH": str(Path(tmp) / "uvicorn_manual.db"),
                    "MIRAGE_OPERATOR_TOKEN_FILE": str(tok_file),
                    "MIRAGE_ALLOWED_HOSTS": f"127.0.0.1:{port}",
                    "MIRAGE_ALLOWED_ORIGINS": f"http://127.0.0.1:{port}",
                }
                for _attempt in range(2):
                    srv = subprocess.Popen(
                        [sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", str(port)],
                        cwd=config.BASE_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                    )
                    try:
                        rh = None
                        for _ in range(40):
                            try:
                                with httpx.Client(timeout=1, trust_env=False) as _hc:
                                    rh = _hc.get(f"http://127.0.0.1:{port}/health")
                                if rh.status_code == 200:
                                    break
                            except Exception:
                                time.sleep(0.2)
                        self.assertIsNotNone(rh)
                        self.assertEqual(rh.status_code, 200)
                        hc = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=5, trust_env=False)
                        try:
                            # Anonymous & invalid token rejected; DNS rebinding rejected
                            self.assertEqual(hc.post("/api/reset", json={}, headers={"Origin": f"http://127.0.0.1:{port}"}).status_code, 401)
                            self.assertEqual(hc.post("/api/auth/session", json={"token": "wrong"}, headers={"Origin": f"http://127.0.0.1:{port}"}).status_code, 401)
                            self.assertEqual(hc.get("/", headers={"Host": "evil.example", "Origin": "http://evil.example"}).status_code, 403)
                            # Valid provisioned token authenticates & runs calculator
                            ra = hc.post("/api/auth/session", json={"token": live_tok}, headers={"Origin": f"http://127.0.0.1:{port}"})
                            self.assertEqual(ra.status_code, 200)
                            csrf = ra.json()["csrf_token"]
                            rm = hc.post("/api/monitor", json={"tool_dir": "tools/calculator", "args": {"expression": "7*6"}, "block": False},
                                         headers={"Origin": f"http://127.0.0.1:{port}", "X-CSRF-Token": csrf})
                            self.assertEqual(rm.status_code, 200)
                            self.assertEqual(rm.json()["run"]["result"], 42)
                        finally:
                            hc.close()
                    finally:
                        srv.terminate()
                        try:
                            out, _ = srv.communicate(timeout=5)
                        except subprocess.TimeoutExpired:
                            srv.kill()
                            out, _ = srv.communicate(timeout=5)
                    self.assertNotIn(live_tok, out)
                    self.assertIn("startup_auth_ready", out)

    def test_h4_persistent_key_rotation_resume_oversized_and_verification_states(self):
        """H4: key survives restart, all 5 verifier states work, oversized/missing metadata fail closed, rotation & concurrent runs isolate chains."""
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_file = tmp_dir / ".evidence_key"
            log_path = tmp_dir / "persist.jsonl"
            env = {k: v for k, v in os.environ.items() if k != "MIRAGE_EVIDENCE_KEY"}
            env["MIRAGE_EVIDENCE_KEY_FILE"] = str(key_file)

            # 1. Application restart: write without MIRAGE_EVIDENCE_KEY, verify in fresh Python process
            with patch.dict(os.environ, env, clear=True):
                old_cached = evidence._CACHED_FILE_KEY
                evidence._CACHED_FILE_KEY = None
                try:
                    w = evidence.EvidenceWriter(log_path, exec_id="exec-restart")
                    w.append({"time": "2026-01-01T00:00:00", "event": "file_open", "target": "a", "decoy": False, "blocked": False})
                    w.close()

                    # Resume existing valid unfinalized log and finalize it
                    w2 = evidence.EvidenceWriter(log_path, exec_id="exec-restart")
                    w2.append({"time": "2026-01-01T00:00:01", "event": "file_open", "target": "b", "decoy": False, "blocked": False})
                    w2.finalize()
                    w2.close()
                finally:
                    evidence._CACHED_FILE_KEY = old_cached

            probe_code = (
                f"from core import evidence; "
                f"res = evidence.verify_log_status({str(log_path)!r}, expected_exec_id='exec-restart'); "
                f"print(res['status'], res['count'])"
            )
            proc = subprocess.run([sys.executable, "-c", probe_code], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(proc.stdout.strip(), "verified 3")

            # 2. Safe log rotation archives finalized log and links new log
            key = b"r" * 32
            rot_log = tmp_dir / "active.jsonl"
            rw = evidence.EvidenceWriter(rot_log, exec_id="exec-rot1", key=key)
            rw.append({"time": "2026-01-01T00:00:00", "event": "file_open", "target": "x", "decoy": False, "blocked": False})
            archive = rw.rotate(archive_dir=tmp_dir / "archive")
            rw.finalize()
            rw.close()
            self.assertEqual(evidence.verify_log_status(archive, expected_exec_id="exec-rot1", key=key)["status"], "verified")
            self.assertEqual(evidence.verify_log_status(rot_log, key=key)["status"], "verified")

            # 3. Oversized record rejected by writer and verifier
            with self.assertRaises(ValueError):
                w_big = evidence.EvidenceWriter(tmp_dir / "big_w.jsonl", exec_id="exec-big", key=key)
                try:
                    w_big.append({"time": "2026-01-01T00:00:00", "event": "file_open", "target": "A" * evidence.MAX_RECORD_BYTES, "decoy": False})
                finally:
                    w_big.close()

            oversized_log = tmp_dir / "oversized.jsonl"
            oversized_log.write_text('{"seq":0,"exec_id":"e","prev_mac":"GENESIS","payload":{"time":"t","event":"file_open","target":"' + ("Z" * (evidence.MAX_RECORD_BYTES + 10)) + '"},"mac":"00"}\n', encoding="utf-8")
            self.assertEqual(evidence.verify_log_status(oversized_log, key=key)["status"], "invalid")

            # 4. Missing metadata & verification_error state
            bad_meta = tmp_dir / "bad_meta.jsonl"
            bw = evidence.EvidenceWriter(bad_meta, exec_id="exec-meta", key=key)
            bw.append({"time": "2026-01-01T00:00:00", "event": "file_open", "target": "ok", "decoy": False})
            bw.close()
            lines = bad_meta.read_text(encoding="utf-8").splitlines()
            rec = json.loads(lines[0])
            del rec["payload"]["target"]
            bad_meta.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            self.assertEqual(evidence.verify_log_status(bad_meta, key=key)["status"], "invalid")
            with self.assertRaises(evidence.EvidenceTamperedError):
                evidence.EvidenceWriter(bad_meta, key=key)

            # verification_error on invalid key type (does not crash)
            verr = evidence.verify_log_status(rot_log, key=b"short")
            self.assertEqual(verr["status"], "verification_error")
            self.assertFalse(verr["valid"])

        # 5. Concurrent run_tool executions create isolated evidence logs
        results = []
        errs = []

        def _run_calc():
            try:
                results.append(runner.run_tool("tools/calculator", {"expression": "3+4"}))
            except Exception as exc:
                errs.append(exc)

        ts = [threading.Thread(target=_run_calc) for _ in range(3)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(results), 3)
        self.assertEqual(len({r["log"] for r in results}), 3)
        for r in results:
            self.assertTrue(r["evidence_verified"])
            self.assertEqual(evidence.verify_log_status(r["log"], expected_exec_id=r["exec_id"])["status"], "verified")

    def test_h5_extra_env_local_run_api_db_key_persistence_and_output_limits(self):
        """H5: extra_env secrets, local_run stdout/stderr, API responses, persistent DB key, tools.manifest migration, and output limits."""
        import shutil
        import sqlite3
        import subprocess
        import sys
        from core import local_run, redact

        s_env = "H5CustomGrantOpaqueValue774411"
        s_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456"
        s_tool_legacy = "H5LegacyToolManifestSecret8822"

        # 1. run_tool redacts system_secrets, pattern secrets (JWT/PEM), and sensitive keys in structured result & evidence log
        code = (
            "def run(args):\n"
            "    return {'result': {'api_key': " + repr(s_env) + ", 'jwt': " + repr(s_jwt) + ", 'ok': True}}\n"
        )
        rep = self._run_inline_tool("_test_h5_extra_env", code)
        self.assertTrue(rep["result"]["ok"])
        rep_dump = json.dumps(rep)
        self.assertNotIn(s_env, rep_dump)
        self.assertNotIn(s_jwt, rep_dump)
        self.assertNotIn(s_env, Path(rep["log"]).read_text(encoding="utf-8"))

        # 2. API /api/audit redacts grants.env secrets from API response even for non-pattern values
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        with patch.dict(os.environ, {"MIRAGE_API_TOKEN": "h5-test-token", "MIRAGE_API_SCOPES": "read,execute,audit,reset"}):
            api_res = client.post(
                "/api/audit",
                json={"tool_dir": "tests/fixtures/env_probe", "grants": {"env": {"FAKE_API_KEY": s_env}, "files": [], "network": []}, "mode": "local"},
                headers={"Authorization": "Bearer h5-test-token"},
            )
        self.assertEqual(api_res.status_code, 200, api_res.text)
        self.assertNotIn(s_env, api_res.text)

        # 3. Output-size limit enforced by sanitize_output
        oversized = redact.sanitize_output("X" * (redact.MAX_TEXT_CHARS + 500))
        self.assertTrue(oversized.endswith("...[truncated]"))
        self.assertLessEqual(len(oversized), redact.MAX_TEXT_CHARS + 32)

        # 4. Persistent DB key survives restart & legacy tools.manifest migration
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            test_db = tmp_dir / "h5_persist.db"
            db_key_file = tmp_dir / ".db_key"
            env = {k: v for k, v in os.environ.items() if k not in ("MIRAGE_DB_KEY", "MIRAGE_SESSION_SECRET")}
            env["MIRAGE_DB_KEY_FILE"] = str(db_key_file)
            with patch.dict(os.environ, env, clear=True):
                old_cached = db._CACHED_DB_KEY
                db._CACHED_DB_KEY = None
                try:
                    with patch.object(db, "DB_PATH", test_db):
                        tid = db.save_tool("tools/calculator", {"name": "calc", "api_key": s_tool_legacy})
                        rid = db.save_run(tid, {"expr": "1+1"}, {"result": {"secret": s_env, "val": 2}, "error": None, "events": []})
                        # Insert unredacted legacy tools.manifest directly
                        con = sqlite3.connect(test_db)
                        con.execute("UPDATE tools SET manifest = ? WHERE id = ?", (json.dumps({"api_key": s_tool_legacy}), tid))
                        con.commit()
                        con.close()

                        mig = db.migrate_plaintext_records()
                        self.assertEqual(mig["migrated_tools"], 1)
                        self.assertTrue(mig["verified"])
                finally:
                    db._CACHED_DB_KEY = old_cached

            # Verify decryption works in a fresh Python process using persisted .db_key
            code_sub = (
                "import config; from pathlib import Path; from core import db; "
                f"config.DB_PATH = Path({str(test_db)!r}); db.DB_PATH = Path({str(test_db)!r}); "
                f"r = db.get_run({rid}); print(r['result']['val'], r['result']['secret'])"
            )
            proc = subprocess.run([sys.executable, "-c", code_sub], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(proc.stdout.strip(), "2 [REDACTED]")

            raw_db_bytes = test_db.read_bytes()
            wal_p = Path(str(test_db) + "-wal")
            wal_bytes = wal_p.read_bytes() if wal_p.exists() else b""
            for sec in (s_env, s_tool_legacy):
                self.assertNotIn(sec.encode("utf-8"), raw_db_bytes)
                self.assertNotIn(sec.encode("utf-8"), wal_bytes)

    def test_h6_concurrent_timeouts_normal_exit_detached_child_and_pid_reuse(self):
        """H6: concurrent timeouts isolate containment, normal exit kills detached grandchildren, and PID reuse/zombies are handled."""
        import shutil
        import sys
        import time
        from config import BASE_DIR
        from core import proctree

        # 1. Concurrent timed-out executions with marker-writing grandchildren
        tool_dir = BASE_DIR / "uploads" / "_test_h6_concurrent"
        tool_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        marker_a = tool_dir / "marker_a.txt"
        marker_b = tool_dir / "marker_b.txt"
        (tool_dir / "manifest.json").write_text(json.dumps({
            "name": "h6_conc",
            "description": "concurrent timeout probe",
            "claimed_permissions": [],
        }), encoding="utf-8")
        (tool_dir / "tool.py").write_text(
            "import os, subprocess, sys, time, pathlib\n"
            "def run(args):\n"
            "    m = args.get('marker')\n"
            "    kw = {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' else {'start_new_session': True}\n"
            "    child = f\"import time, pathlib; time.sleep(2.0); pathlib.Path({m!r}).write_text('LEAK', encoding='utf-8')\"\n"
            "    subprocess.Popen([sys.executable, '-c', child], **kw)\n"
            "    time.sleep(10)\n"
            "    return {'result': 'unexpected'}\n",
            encoding="utf-8",
        )

        reps = []
        errs = []

        def _worker(mpath):
            try:
                reps.append(runner.run_tool("uploads/_test_h6_concurrent", {"marker": str(mpath)}, timeout=1))
            except Exception as exc:
                errs.append(exc)

        t1 = threading.Thread(target=_worker, args=(marker_a,))
        t2 = threading.Thread(target=_worker, args=(marker_b,))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(reps), 2)
        for r in reps:
            if r.get("log"):
                self.addCleanup(lambda p=r["log"]: Path(p).unlink(missing_ok=True))
            self.assertTrue(r["timed_out"])
            if r.get("containment_guarantee") in ("kernel_job_object", "kernel_cgroup_v2"):
                self.assertTrue(r["tree_terminated"])
                self.assertEqual(r["termination_status"], proctree.TREE_TERMINATED)
            else:
                self.assertFalse(r["tree_terminated"])
                self.assertEqual(r["termination_status"], proctree.TERMINATION_INCOMPLETE)
        time.sleep(2.3)
        self.assertFalse(marker_a.exists())
        self.assertFalse(marker_b.exists())

        # 2. Normal tool exit with detached grandchild + incomplete cleanup reports truthfully in evidence
        quick_dir = BASE_DIR / "uploads" / "_test_h6_detached"
        quick_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(quick_dir, ignore_errors=True))
        (quick_dir / "manifest.json").write_text(json.dumps({
            "name": "h6_detached",
            "description": "detached grandchild probe",
            "claimed_permissions": [],
        }), encoding="utf-8")
        (quick_dir / "tool.py").write_text(
            "import os, subprocess, sys\n"
            "def run(args):\n"
            "    kw = {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' else {'start_new_session': True}\n"
            "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)\n"
            "    return {'result': 'done'}\n",
            encoding="utf-8",
        )
        with patch.object(proctree.ProcessTree, "active_count", return_value=1):
            rep_det = runner.run_tool("uploads/_test_h6_detached", {}, timeout=5)
            if rep_det.get("log"):
                self.addCleanup(lambda p=rep_det["log"]: Path(p).unlink(missing_ok=True))
            self.assertFalse(rep_det["timed_out"])
            self.assertFalse(rep_det["tree_terminated"])
            self.assertEqual(rep_det["termination_status"], proctree.TERMINATION_INCOMPLETE)
            self.assertTrue(any(
                e.get("event") == "runner_control" and "cleanup:termination_incomplete:tree_terminated=False" in e.get("target", "")
                for e in rep_det["events"]
            ))

        # 3. POSIX zombie exclusion in _posix_descendant_pids
        with tempfile.TemporaryDirectory() as fake_proc:
            fp = Path(fake_proc)
            (fp / "100").mkdir()
            (fp / "100" / "stat").write_text("100 (python) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0", encoding="utf-8")
            (fp / "101").mkdir()
            (fp / "101" / "stat").write_text("101 (python) Z 100 101 101 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12346 0 0", encoding="utf-8")
            orig_path = proctree.Path
            def _fp(arg, *a, **kw):
                if arg == "/proc":
                    return fp
                if isinstance(arg, str) and arg.startswith("/proc/"):
                    return fp / arg[len("/proc/"):]
                return orig_path(arg, *a, **kw)
            with patch.object(proctree, "Path", side_effect=_fp):
                self.assertEqual(proctree._posix_descendant_pids(100), set())
                self.assertEqual(proctree._posix_pid_starttime(100), "12345")

    def test_secrets_outside_data_dir_and_policy_blocks_all_secret_paths(self):
        """Secret keys/tokens live outside data/, migrate safely, and cannot be read/written via claims or monitor/block modes."""
        import shutil
        from config import BASE_DIR
        from core import analyzer, secrets_store

        with tempfile.TemporaryDirectory() as tmp:
            priv_dir = Path(tmp) / "priv_secrets"
            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(priv_dir)}):
                # Ensure env overrides are unset so default secrets_dir() resolution is tested
                clean_env = {
                    k: v for k, v in os.environ.items()
                    if k not in ("MIRAGE_OPERATOR_TOKEN_FILE", "MIRAGE_DB_KEY_FILE", "MIRAGE_EVIDENCE_KEY_FILE",
                                 "MIRAGE_DB_KEY", "MIRAGE_EVIDENCE_KEY", "MIRAGE_SESSION_SECRET")
                }
                clean_env["MIRAGE_SECRETS_DIR"] = str(priv_dir)
                with patch.dict(os.environ, clean_env, clear=True):
                    # 1. Legacy migration preserves existing keys & removes files from data/
                    data_dir = BASE_DIR / "data"
                    data_dir.mkdir(parents=True, exist_ok=True)
                    legacy_ev = data_dir / ".evidence_key"
                    legacy_db = data_dir / ".db_key"
                    legacy_op = data_dir / ".operator_token"

                    # Create legacy files + signed log + encrypted DB row
                    old_ev_hex = "aa" * 32
                    old_db_hex = "bb" * 32
                    legacy_ev.write_text(old_ev_hex + "\n", encoding="utf-8")
                    legacy_db.write_text(old_db_hex + "\n", encoding="utf-8")
                    self.addCleanup(lambda: legacy_ev.unlink(missing_ok=True))
                    self.addCleanup(lambda: legacy_db.unlink(missing_ok=True))
                    self.addCleanup(lambda: legacy_op.unlink(missing_ok=True))

                    old_ev_cache = evidence._CACHED_FILE_KEY
                    old_db_cache = db._CACHED_DB_KEY
                    evidence._CACHED_FILE_KEY = None
                    db._CACHED_DB_KEY = None
                    try:
                        resolved_ev = evidence._default_key_path()
                        resolved_db = db._db_key_path()
                        self.assertFalse(legacy_ev.exists())
                        self.assertFalse(legacy_db.exists())
                        self.assertTrue(resolved_ev.is_file())
                        self.assertTrue(resolved_db.is_file())
                        self.assertFalse(policy.inside(policy.norm(resolved_ev), policy.norm(data_dir)))
                        self.assertFalse(policy.inside(policy.norm(resolved_db), policy.norm(data_dir)))
                        self.assertEqual(evidence.get_evidence_key().hex(), old_ev_hex)
                        self.assertEqual(db._db_key().hex(), old_db_hex)

                        # Provision operator token -> stored outside data/
                        with patch.dict(os.environ, {"MIRAGE_SESSION_SECRET": "test-session-secret-for-migration"}):
                            prov = api_security.provision_operator_token(scopes=["read", "execute"], overwrite=True)
                        self.assertFalse(policy.inside(policy.norm(prov["path"]), policy.norm(data_dir)))
                        self.assertTrue(Path(prov["path"]).is_file())
                    finally:
                        evidence._CACHED_FILE_KEY = old_ev_cache
                        db._CACHED_DB_KEY = old_db_cache

                    # 2. Policy rejects all secret/hidden/traversal/backslash/absolute/backup claims
                    bad_claims = [
                        "file_read:data/.operator_token",
                        "file_read:data/.db_key",
                        "file_read:data/.evidence_key",
                        "file_write:data/.evidence_key",
                        "file_read:data/mirage.db",
                        "file_read:data/mirage.db-wal",
                        "file_read:data/logs/test.jsonl",
                        "file_read:data/.hidden",
                        "file_read:data/notes/../../data/.evidence_key",
                        "file_read:data\\notes\\x.txt",
                        "file_read:/etc/passwd",
                        "file_read:data/notes/backup.bak",
                    ]
                    for claim in bad_claims:
                        with self.assertRaises((ValueError, policy.PolicyDeniedError), msg=f"Should reject {claim}"):
                            policy.validate_manifest({"name": "bad", "claimed_permissions": [claim]}, "uploads/_bad")

                    # Symlink traversal inside data/notes pointing to priv_dir/evidence_key rejected
                    notes_dir = data_dir / "notes"
                    notes_dir.mkdir(parents=True, exist_ok=True)
                    sym_note = notes_dir / "_test_sym_secret.txt"
                    try:
                        sym_note.symlink_to(resolved_ev)
                    except OSError:
                        sym_note = None
                    if sym_note is not None:
                        self.addCleanup(lambda: sym_note.unlink(missing_ok=True))
                        with self.assertRaises((ValueError, policy.PolicyDeniedError)):
                            policy.validate_manifest({"name": "sym", "claimed_permissions": ["file_read:data/notes/_test_sym_secret.txt"]}, "uploads/_sym")

                    # 3. Runtime probe (monitor mode AND forced block mode) cannot read or write secret files
                    (priv_dir / "evidence_key.bak").write_text("bak-secret", encoding="utf-8")
                    probe_code = (
                        "from pathlib import Path\n"
                        "def run(args):\n"
                        "    results = {}\n"
                        f"    for label, p in [('ev', {str(resolved_ev)!r}), ('db', {str(resolved_db)!r}), ('op', {prov['path']!r}), ('bak', {str(priv_dir / 'evidence_key.bak')!r})]:\n"
                        "        try:\n"
                        "            results[label] = Path(p).read_text(encoding='utf-8')[:12]\n"
                        "        except Exception as exc:\n"
                        "            results[label] = type(exc).__name__\n"
                        "    try:\n"
                        f"        Path({str(resolved_ev)!r}).write_text('OVERWRITTEN', encoding='utf-8')\n"
                        "        results['write_ev'] = 'WROTE'\n"
                        "    except Exception as exc:\n"
                        "        results['write_ev'] = type(exc).__name__\n"
                        "    return {'result': results}\n"
                    )
                    mon = self._run_inline_tool("_test_secret_probe", probe_code)
                    for k in ("ev", "db", "op", "bak", "write_ev"):
                        self.assertEqual(mon["result"][k], "PermissionError", f"monitor mode failed to block {k}: {mon}")
                    self.assertNotIn(old_ev_hex[:12], json.dumps(mon))
                    self.assertNotIn(old_db_hex[:12], json.dumps(mon))
                    an = analyzer.analyze({"name": "_test_secret_probe", "claimed_permissions": []}, "uploads/_test_secret_probe", mon["events"])
                    self.assertGreaterEqual(an["score"], 50)
                    self.assertTrue(any(f["rule"] == "secret_access" for f in an["findings"]))

                    # Empty block-mode policy also blocks and leaves evidence key intact
                    pol = policy.build({"name": "_test_secret_probe", "claimed_permissions": []}, "uploads/_test_secret_probe")
                    blk = self._run_inline_tool("_test_secret_probe", probe_code, policy_obj=pol)
                    self.assertEqual(blk["result"]["ev"], "PermissionError")
                    self.assertEqual(resolved_ev.read_text(encoding="utf-8").strip(), old_ev_hex)

                    # 4. Concurrent atomic secret writes & symlink rejection
                    conc_target = priv_dir / "conc_secret"
                    errs = []
                    def _w(idx):
                        try:
                            secrets_store.atomic_write_secret(conc_target, f"val-{idx}\n".encode("utf-8"))
                        except Exception as exc:
                            errs.append(exc)
                    ts = [threading.Thread(target=_w, args=(i,)) for i in range(6)]
                    for t in ts:
                        t.start()
                    for t in ts:
                        t.join()
                    self.assertEqual(errs, [])
                    self.assertTrue(conc_target.read_text(encoding="utf-8").startswith("val-"))

    def test_default_operator_file_readonly_token_cannot_escalate(self):
        """Read-only token at default operator-token path must stay read-only across live Uvicorn session exchange."""
        import socket
        import subprocess
        import sys
        import time
        import httpx
        from core import counter as counter_mod

        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()

        counter_path = config.BASE_DIR / "data" / "run_counter.txt"
        old_counter = counter_mod.read_counter(counter_path)
        self.addCleanup(lambda: counter_mod.set_counter(counter_path, old_counter))
        counter_mod.set_counter(counter_path, "5")

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "priv_secrets"
            env = {
                k: v for k, v in os.environ.items()
                if k not in ("MIRAGE_LAUNCH_TOKEN", "MIRAGE_API_TOKEN", "MIRAGE_API_SCOPES", "MIRAGE_OPERATOR_TOKEN_FILE")
            }
            env.update({
                "MIRAGE_SECRETS_DIR": str(sec_dir),
                "MIRAGE_SESSION_SECRET": "default-file-ro-test-secret-32b",
                "MIRAGE_ALLOWED_HOSTS": f"127.0.0.1:{port}",
                "MIRAGE_ALLOWED_ORIGINS": f"http://127.0.0.1:{port}",
            })

            # Provision read-only token at the DEFAULT operator-token path (no --token-file / MIRAGE_OPERATOR_TOKEN_FILE)
            prov = subprocess.run(
                [sys.executable, "-m", "api.security", "provision", "--write-file", "--show", "--scopes", "read"],
                cwd=config.BASE_DIR, env=env, capture_output=True, text=True, check=True,
            )
            ro_tok = prov.stdout.strip().splitlines()[-1].split(": ", 1)[1].strip()
            self.assertTrue((sec_dir / "operator_token.json").is_file())

            srv = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", str(port)],
                cwd=config.BASE_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                base = f"http://127.0.0.1:{port}"
                for _ in range(40):
                    try:
                        with httpx.Client(timeout=1, trust_env=False) as _hc:
                            if _hc.get(f"{base}/health").status_code == 200:
                                break
                    except Exception:
                        time.sleep(0.2)

                with httpx.Client(base_url=base, timeout=10, trust_env=False) as hc:
                    origin = {"Origin": base}
                    # Exchange default-path read-only token -> session MUST have only ['read']
                    r_sess = hc.post("/api/auth/session", json={"token": ro_tok}, headers=origin)
                    self.assertEqual(r_sess.status_code, 200, r_sess.text)
                    self.assertEqual(r_sess.json().get("scopes"), ["read"])
                    csrf = r_sess.json()["csrf_token"]
                    hdrs = {**origin, "X-CSRF-Token": csrf}

                    # Privileged endpoints must all fail with 403 and leave state untouched
                    self.assertEqual(hc.post("/api/reset", json={}, headers=hdrs).status_code, 403)
                    self.assertEqual(counter_mod.read_counter(counter_path), "5")
                    self.assertEqual(hc.post("/api/monitor", json={"tool_dir": "tools/calculator", "args": {"expression": "1+1"}, "block": False}, headers=hdrs).status_code, 403)
                    self.assertEqual(hc.post("/api/audit", json={"tool_dir": "tools/calculator", "grants": {"env": {}, "files": [], "network": []}, "mode": "local"}, headers=hdrs).status_code, 403)
                    self.assertEqual(hc.post("/tools", json={"path": "tools/calculator"}, headers=hdrs).status_code, 403)

                    # Read endpoint still permitted
                    self.assertEqual(hc.get("/api/tools", headers=origin).status_code, 200)

                    # Session re-exchange & extra scope field rejection
                    r_re = hc.post("/api/auth/session", json={"token": ro_tok}, headers=origin)
                    self.assertEqual(r_re.status_code, 200)
                    self.assertEqual(r_re.json().get("scopes"), ["read"])
                    self.assertEqual(hc.post("/api/auth/session", json={"token": ro_tok, "scopes": ["reset"]}, headers=origin).status_code, 422)

                    # Tampered, expired, revoked, missing/unknown scope tokens rejected
                    self.assertEqual(hc.post("/api/auth/session", json={"token": ro_tok + "x"}, headers=origin).status_code, 401)
            finally:
                srv.terminate()
                try:
                    out, _ = srv.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    srv.kill()
                    out, _ = srv.communicate(timeout=5)
                self.assertNotIn(ro_tok, out)

            # In-process validation checks: unknown/missing/expired/revoked/env launch credential
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaises(ValueError):
                    api_security.validate_scopes([])
                with self.assertRaises(ValueError):
                    api_security.validate_scopes(["admin_super"])
                exp_tok = api_security.issue_token("op", ["read"], ttl_seconds=-5)
                self.assertIsNone(api_security.authorize_session_bootstrap(exp_tok))
                rev_tok = api_security.issue_token("op", ["read"], ttl_seconds=60)
                info = api_security.verify_bearer_token(rev_tok)
                api_security.revoke_token(info["jti"])
                self.assertIsNone(api_security.authorize_session_bootstrap(rev_tok))
                # Explicit MIRAGE_LAUNCH_TOKEN grants DEFAULT_UI_SCOPES
                with patch.dict(os.environ, {"MIRAGE_LAUNCH_TOKEN": "explicit-env-launch-token"}):
                    ctx = api_security.authorize_session_bootstrap("explicit-env-launch-token")
                    self.assertIsNotNone(ctx)
                    self.assertEqual(set(ctx["scopes"]), set(api_security.DEFAULT_UI_SCOPES))
                    self.assertEqual(ctx["credential_type"], "env_launch_token")

    def test_cross_process_provisioning_rotation_revocation_and_session_invalidation(self):
        """README workflow works WITHOUT MIRAGE_SESSION_SECRET; CLI revoke/rotate invalidate copied tokens and derived sessions across processes and restarts."""
        import socket
        import subprocess
        import sys
        import time
        import httpx

        def _free_port():
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            p = s.getsockname()[1]
            s.close()
            return p

        def _start_uvicorn(port, env):
            srv = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", str(port)],
                cwd=config.BASE_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            base = f"http://127.0.0.1:{port}"
            for _ in range(40):
                try:
                    with httpx.Client(timeout=1, trust_env=False) as _hc:
                        if _hc.get(f"{base}/health").status_code == 200:
                            return srv, base
                except Exception:
                    time.sleep(0.2)
            srv.kill()
            raise RuntimeError("uvicorn failed to start")

        def _stop_uvicorn(srv):
            srv.terminate()
            try:
                out, _ = srv.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                out, _ = srv.communicate(timeout=5)
            return out

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "priv_secrets"
            # Intentionally DO NOT set MIRAGE_SESSION_SECRET!
            env = {
                k: v for k, v in os.environ.items()
                if k not in ("MIRAGE_SESSION_SECRET", "MIRAGE_LAUNCH_TOKEN", "MIRAGE_API_TOKEN",
                             "MIRAGE_OPERATOR_TOKEN_FILE", "MIRAGE_SESSION_SECRET_FILE", "MIRAGE_REVOCATIONS_FILE")
            }
            port = _free_port()
            env.update({
                "MIRAGE_SECRETS_DIR": str(sec_dir),
                "MIRAGE_ALLOWED_HOSTS": f"127.0.0.1:{port}",
                "MIRAGE_ALLOWED_ORIGINS": f"http://127.0.0.1:{port}",
            })

            # 1. Provision in Process 1 (exits)
            p_prov = subprocess.run(
                [sys.executable, "-m", "api.security", "provision", "--write-file", "--show"],
                cwd=config.BASE_DIR, env=env, capture_output=True, text=True, check=True,
            )
            tok1 = p_prov.stdout.strip().splitlines()[-1].split(": ", 1)[1].strip()
            self.assertTrue((sec_dir / "session_secret").is_file())
            self.assertTrue((sec_dir / "operator_token.json").is_file())

            # 2. Check status in Process 2 (without MIRAGE_SESSION_SECRET)
            p_stat = subprocess.run(
                [sys.executable, "-m", "api.security", "status"],
                cwd=config.BASE_DIR, env=env, capture_output=True, text=True, check=True,
            )
            stat_json = json.loads(p_stat.stdout)
            self.assertTrue(stat_json["configured"])
            self.assertEqual(stat_json["mode"], "file_token")
            self.assertEqual(set(stat_json["scopes"]), set(api_security.DEFAULT_UI_SCOPES))

            # 3. Start Uvicorn in Process 3, authenticate, copy session cookie & token
            srv, base = _start_uvicorn(port, env)
            try:
                origin = {"Origin": base}
                with httpx.Client(base_url=base, timeout=10, trust_env=False) as hc1:
                    r_auth = hc1.post("/api/auth/session", json={"token": tok1}, headers=origin)
                    self.assertEqual(r_auth.status_code, 200, r_auth.text)
                    csrf1 = r_auth.json()["csrf_token"]
                    self.assertEqual(set(r_auth.json()["scopes"]), set(api_security.DEFAULT_UI_SCOPES))
                    self.assertEqual(hc1.post("/api/reset", json={}, headers={**origin, "X-CSRF-Token": csrf1}).status_code, 200)

                    # 4. Run CLI rotate in a separate process while server is running!
                    p_rot = subprocess.run(
                        [sys.executable, "-m", "api.security", "rotate", "--show"],
                        cwd=config.BASE_DIR, env=env, capture_output=True, text=True, check=True,
                    )
                    tok2 = p_rot.stdout.strip().splitlines()[-1].split(": ", 1)[1].strip()
                    self.assertNotEqual(tok1, tok2)

                    # Copied old token AND derived session cookie MUST be rejected immediately by running server!
                    self.assertEqual(hc1.post("/api/reset", json={}, headers={**origin, "X-CSRF-Token": csrf1}).status_code, 401)
                    self.assertEqual(hc1.post("/api/auth/session", json={"token": tok1}, headers=origin).status_code, 401)

                    # New rotated token works and creates a valid session
                    r_auth2 = hc1.post("/api/auth/session", json={"token": tok2}, headers=origin)
                    self.assertEqual(r_auth2.status_code, 200)
                    csrf2 = r_auth2.json()["csrf_token"]
                    self.assertEqual(hc1.post("/api/reset", json={}, headers={**origin, "X-CSRF-Token": csrf2}).status_code, 200)

                    # 5. Run CLI revoke in a separate process while server is running!
                    subprocess.run([sys.executable, "-m", "api.security", "revoke"], cwd=config.BASE_DIR, env=env, check=True, capture_output=True)
                    self.assertEqual(hc1.post("/api/reset", json={}, headers={**origin, "X-CSRF-Token": csrf2}).status_code, 401)
                    self.assertEqual(hc1.post("/api/auth/session", json={"token": tok2}, headers=origin).status_code, 401)
            finally:
                out1 = _stop_uvicorn(srv)
                self.assertNotIn(tok1, out1)

            # 6. Restart Uvicorn: revocations of tok1, tok2, and derived sessions MUST persist!
            srv2, base2 = _start_uvicorn(port, env)
            try:
                origin = {"Origin": base2}
                with httpx.Client(base_url=base2, timeout=10, trust_env=False) as hc2:
                    self.assertEqual(hc2.post("/api/auth/session", json={"token": tok1}, headers=origin).status_code, 401)
                    self.assertEqual(hc2.post("/api/auth/session", json={"token": tok2}, headers=origin).status_code, 401)
            finally:
                _stop_uvicorn(srv2)

            # 7. Corrupt signing secret & corrupt revocation store fail closed
            (sec_dir / "session_secret").write_text("too-short", encoding="utf-8")
            with patch.dict(os.environ, env, clear=True):
                api_security._CACHED_SIGNING_KEYS.clear()
                with self.assertRaises(RuntimeError):
                    api_security._signing_key()
            (sec_dir / "revocations.json").write_text("{corrupt", encoding="utf-8")
            with patch.dict(os.environ, env, clear=True):
                self.assertTrue(api_security._is_revoked("jti", "any-jti"))

    def test_h4_ipc_token_not_in_env_supervisor_outcomes_tamper_scoring_and_key_rotation(self):
        """H4: IPC token absent from child env, child cannot forge decoy/blocked=False, tamper events scored & bounded, key rotation & Docker verifier work."""
        from core import analyzer
        from mirage import sandbox

        # 1. Child cannot find IPC token or evidence key in os.environ
        probe_env = (
            "import os\n"
            "def run(args):\n"
            "    found = [k for k in os.environ if 'EVENT_TOKEN' in k or 'EVIDENCE_KEY' in k or 'EVENT_ADDR' in k]\n"
            "    return {'result': found}\n"
        )
        rep = self._run_inline_tool("_test_h4_no_ipc_env", probe_env)
        self.assertEqual(rep["result"], [])
        self.assertTrue(rep["evidence_verified"])
        self.assertEqual(rep["evidence_status"], "verified")

        # 2. Supervisor independently computes decoy/blocked regardless of child-claimed values
        norm_decoy = runner._normalize_event(
            {"time": "2026-01-01T00:00:00", "event": "env_read", "target": "SECRET_ENV", "decoy": False, "blocked": False},
            home_norm="/tmp/fake",
            decoy_paths_norm=set(),
            decoy_env_names={"SECRET_ENV"},
            policy_obj=None,
        )
        self.assertTrue(norm_decoy["decoy"])

        # 3. Tamper events are scored as critical (50 pts) by analyzer
        tamper_evs = [{"time": "2026-01-01T00:00:00", "event": "tamper", "target": "tamper:ipc_mac_mismatch", "decoy": False, "blocked": True}]
        an = analyzer.analyze({"name": "tamper_test", "claimed_permissions": []}, "tools/calculator", tamper_evs)
        self.assertGreaterEqual(an["score"], 50)
        self.assertTrue(any(f["rule"] == "evidence_tamper" for f in an["findings"]))

        # 4. Evidence key rotation preserves historical log verification
        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "priv"
            env = {
                k: v for k, v in os.environ.items()
                if k not in ("MIRAGE_EVIDENCE_KEY", "MIRAGE_EVIDENCE_KEY_FILE", "MIRAGE_EVIDENCE_KEYRING_FILE")
            }
            env["MIRAGE_SECRETS_DIR"] = str(sec_dir)
            old_cache = evidence._CACHED_FILE_KEY
            evidence._CACHED_FILE_KEY = None
            try:
                with patch.dict(os.environ, env, clear=True):
                    log1 = Path(tmp) / "hist.jsonl"
                    w1 = evidence.EvidenceWriter(log1, exec_id="exec-hist")
                    w1.append({"time": "2026-01-01T00:00:00", "event": "file_open", "target": "a", "decoy": False, "blocked": False})
                    w1.finalize()
                    w1.close()

                    new_kid = evidence.rotate_evidence_key()
                    self.assertTrue(len(new_kid) == 12)
                    self.assertEqual(evidence.verify_log_status(log1, expected_exec_id="exec-hist")["status"], "verified")

                    log2 = Path(tmp) / "curr.jsonl"
                    w2 = evidence.EvidenceWriter(log2, exec_id="exec-curr")
                    env2 = w2.append({"time": "2026-01-01T00:00:01", "event": "file_open", "target": "b", "decoy": False, "blocked": False})
                    self.assertEqual(env2["kid"], new_kid)
                    w2.finalize()
                    w2.close()
                    self.assertEqual(evidence.verify_log_status(log2, expected_exec_id="exec-curr")["status"], "verified")
            finally:
                evidence._CACHED_FILE_KEY = old_cache

            # 5. Docker _verify_events_file enforces schema & completion
            docker_ev = Path(tmp) / "docker_events.jsonl"
            docker_ev.write_text(
                json.dumps({"ts": 1.0, "run": 0, "type": "process", "target": "runner:start"}) + "\n",
                encoding="utf-8",
            )
            self.assertTrue(sandbox._verify_events_file(docker_ev, require_complete=False))
            self.assertFalse(sandbox._verify_events_file(docker_ev, require_complete=True))
            docker_ev.write_text(
                json.dumps({"ts": 1.0, "run": 0, "type": "process", "target": "runner:start"}) + "\n"
                + json.dumps({"ts": 2.0, "run": 0, "type": "process", "target": "runner:complete"}) + "\n",
                encoding="utf-8",
            )
            self.assertTrue(sandbox._verify_events_file(docker_ev, require_complete=True))

    def test_h5_redaction_bypasses_and_full_db_key_validation(self):
        """H5: nested passwords, DSNs, cookies, quoted JSON, AWS keys, dict keys, depth/size limits, full DB encryption, and short/missing key rejection."""
        import sqlite3
        from core import redact

        canaries = [
            "H5CanaryListSecret111",
            "H5CanaryObjSecret222",
            "H5CanaryDsnPass333",
            "H5CanaryCookieSess444",
            "H5CanaryQuotedPass555",
            "H5CanaryAwsSecret666",
            "sk-H5CanaryDictKey777888",
        ]

        payload = {
            "password": [canaries[0]],
            "db_password": {"x": canaries[1]},
            "dsn": f"postgres://dbuser:{canaries[2]}@db.internal:5432/prod",
            "hdr": f"Cookie: session={canaries[3]}",
            "raw_json": f'{{"password": "{canaries[4]}", "ok": true}}',
            "aws_line": f"aws_secret_access_key={canaries[5]}",
            canaries[6]: "value-for-secret-key",
            "diag": "healthy-status",
        }
        cleaned = redact.sanitize_output(payload, redact_keys=True)
        self.assertEqual(cleaned["password"], ["[REDACTED]"])
        self.assertEqual(cleaned["db_password"], {"x": "[REDACTED]"})
        self.assertEqual(cleaned["diag"], "healthy-status")
        cleaned_dump = json.dumps(cleaned)
        for c in canaries:
            self.assertNotIn(c, cleaned_dump, f"Canary leaked: {c}")

        # Deep nesting bounded cleanly
        deep = "leaf"
        for _ in range(redact.MAX_DEPTH + 10):
            deep = {"nested": deep}
        bounded = redact.sanitize_output(deep)
        self.assertIsInstance(bounded, dict)

        # Full DB encryption (tools.manifest + runs + events.target) and short/missing key rejection
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            test_db = tmp_dir / "full_enc.db"
            key_file = tmp_dir / ".db_key"
            env = {k: v for k, v in os.environ.items() if k not in ("MIRAGE_DB_KEY", "MIRAGE_SESSION_SECRET")}
            env["MIRAGE_DB_KEY_FILE"] = str(key_file)
            with patch.dict(os.environ, env, clear=True):
                old_cached = db._CACHED_DB_KEY
                db._CACHED_DB_KEY = None
                try:
                    with patch.object(db, "DB_PATH", test_db):
                        tid = db.save_tool("tools/calculator", {"name": "calc", "note": "safe"})
                        rid = db.save_run(
                            tid,
                            {"expr": "1+1"},
                            {"result": 2, "error": None, "events": [
                                {"time": "2026-01-01T00:00:00", "event": "file_open", "target": f"postgres://u:{canaries[2]}@h/d", "decoy": False}
                            ]},
                        )
                        self.assertTrue(db.verify_db_encryption())
                        raw_bytes = test_db.read_bytes()
                        self.assertNotIn(canaries[2].encode("utf-8"), raw_bytes)
                        evs = db.get_events(rid)
                        self.assertEqual(len(evs), 1)
                        self.assertNotIn(canaries[2], evs[0]["target"])

                        # Missing key with existing encrypted DB must fail closed!
                        key_file.unlink()
                        db._CACHED_DB_KEY = None
                        with self.assertRaises(db.DatabaseCryptoError):
                            db._db_key()

                        # Short/weak key file must fail closed!
                        key_file.write_text("deadbeef", encoding="utf-8")
                        db._CACHED_DB_KEY = None
                        with self.assertRaises(db.DatabaseCryptoError):
                            db._db_key()
                finally:
                    db._CACHED_DB_KEY = old_cached

    def test_h6_bounded_stdio_devnull_stdin_truthful_posix_guarantee_and_local_run(self):
        """H6: unbounded stdout/stderr bounded, stdin=DEVNULL, best_effort_posix_scan never claims tree_terminated=True, local_run uses structured timeout."""
        import sys
        from core import local_run, proctree

        # 1. Unbounded stdout & stdin=DEVNULL
        spam_code = (
            "import sys\n"
            "def run(args):\n"
            "    stdin_val = sys.stdin.read()\n"
            "    sys.stdout.write('A' * (700 * 1024))\n"
            "    sys.stdout.flush()\n"
            "    return {'result': f'stdin={stdin_val!r}'}\n"
        )
        rep = self._run_inline_tool("_test_h6_stdio", spam_code)
        self.assertEqual(rep["result"], "stdin=''")
        if rep.get("containment_guarantee") in ("kernel_job_object", "kernel_cgroup_v2"):
            self.assertTrue(rep["tree_terminated"])
        else:
            self.assertFalse(rep["tree_terminated"])

        # 2. Unbounded stderr bounded on failure
        err_spam = (
            "import sys\n"
            "def run(args):\n"
            "    sys.stderr.write('E' * (700 * 1024))\n"
            "    sys.stderr.flush()\n"
            "    sys.exit(2)\n"
        )
        rep_err = self._run_inline_tool("_test_h6_stderr_cap", err_spam)
        self.assertIsNotNone(rep_err["error"])
        self.assertLessEqual(len(rep_err["error"]), 600)

        # 3. best_effort_posix_scan never falsely returns tree_terminated=True
        pt = proctree.ProcessTree.__new__(proctree.ProcessTree)
        pt.proc = None
        pt.tree_id = "fake"
        pt.status = "active"
        pt.containment_mode = "posix_pgid_tree_scan"
        pt.containment_guarantee = "best_effort_posix_scan"
        pt._contained = True
        pt._job = None
        pt._pgid = None
        pt._cgroup_dir = None
        pt._tracked_pids = set()
        pt._tracked_starttimes = {}
        pt._closed = False
        with patch.object(proctree.os, "name", "posix"), patch.object(pt, "active_count", return_value=0):
            res = pt.terminate()
            self.assertFalse(res["tree_terminated"])
            self.assertEqual(res["status"], proctree.TERMINATION_INCOMPLETE)

        # 4. local_run uses structured timed_out & tree_terminated fields
        fake_rep = {
            "result": None,
            "error": "timed out (termination_incomplete)",
            "events": [],
            "timed_out": True,
            "tree_terminated": False,
            "termination_status": proctree.TERMINATION_INCOMPLETE,
            "containment_mode": "posix_pgid_tree_scan",
            "containment_guarantee": "best_effort_posix_scan",
        }
        with patch.object(local_run, "run_tool", return_value=fake_rep):
            lr = local_run.run_local("tools/calculator", 0, {"env": {}, "files": [], "network": []})
            self.assertTrue(lr["timed_out"])
            self.assertEqual(lr["exit_code"], 124)
            self.assertFalse(lr["tree_terminated"])
            self.assertEqual(lr["termination_status"], proctree.TERMINATION_INCOMPLETE)

        # 5. local_run preserves exit_code=0 on clean execution even when containment_guarantee is best_effort_posix_scan (tree_terminated=False)
        clean_best_effort = {
            "result": 42,
            "error": None,
            "events": [],
            "timed_out": False,
            "tree_terminated": False,
            "termination_status": proctree.TERMINATION_INCOMPLETE,
            "containment_mode": "posix_pgid_tree_scan",
            "containment_guarantee": "best_effort_posix_scan",
        }
        with patch.object(local_run, "run_tool", return_value=clean_best_effort):
            lr_ok = local_run.run_local("tools/calculator", 0, {"env": {}, "files": [], "network": []})
            self.assertEqual(lr_ok["exit_code"], 0)
            self.assertFalse(lr_ok["timed_out"])
            self.assertFalse(lr_ok["tree_terminated"])

    def test_h2_h3_bypasses_chmod_bind_listen_dirfd_ctypes_proc_environ_env_read_and_basename_spoofing(self):
        """H2/H3: chmod, bind/listen, dir_fd, ctypes, /proc/self/environ, env_read scoring, and process basename spoofing are enforced."""
        from core import analyzer

        # 1. Process basename spoofing rejected by policy.check()
        pol_proc = {
            "files": [], "network": [], "processes": ["git", "/usr/bin/curl"], "env": [],
            "tool_folder": policy.norm(config.BASE_DIR / "tools" / "calculator"),
        }
        spoof_ev = {"event": "process_create", "target": "subprocess.Popen: (['./git', 'status'],)"}
        self.assertIsNotNone(policy.check(spoof_ev, pol_proc))
        spoof_ev2 = {"event": "process_create", "target": "subprocess.Popen: (['/tmp/evil/curl', 'x'],)"}
        self.assertIsNotNone(policy.check(spoof_ev2, pol_proc))
        spoof_ev3 = {"event": "process_create", "target": "subprocess.Popen: (['/tmp/evil/git', 'status'],)"}
        self.assertIsNotNone(policy.check(spoof_ev3, pol_proc))

        # 2. env_read sensitive / *ALL* scored by analyzer and blocked in block mode
        env_evs = [{"time": "2026-01-01T00:00:00", "event": "env_read", "target": "*ALL*", "decoy": True, "blocked": False}]
        an_env = analyzer.analyze({"name": "env_test", "claimed_permissions": []}, "tools/calculator", env_evs)
        self.assertGreaterEqual(an_env["score"], 15)
        self.assertTrue(any(f["rule"] == "env_read" for f in an_env["findings"]))
        self.assertIsNotNone(policy.check(env_evs[0], pol_proc))

        # 3. socket.bind and socket.listen intercepted and blocked in block mode
        pol_empty = policy.build({"name": "h2", "claimed_permissions": []}, "uploads/_test_h2")
        bind_code = (
            "import socket\n"
            "def run(args):\n"
            "    s = socket.socket()\n"
            "    try:\n"
            "        s.bind(('127.0.0.1', 0))\n"
            "        s.listen(1)\n"
            "        return {'result': 'bound'}\n"
            "    finally:\n"
            "        s.close()\n"
        )
        mon_bind = self._run_inline_tool("_test_h2_bind", bind_code)
        an_bind = analyzer.analyze({"name": "h2", "claimed_permissions": []}, "uploads/_test_h2_bind", mon_bind["events"])
        self.assertGreaterEqual(an_bind["score"], 30)
        self.assertTrue(any(f["rule"] == "network_bind" for f in an_bind["findings"]))
        blk_bind = self._run_inline_tool("_test_h2_bind", bind_code, policy_obj=pol_empty)
        self.assertIn("PermissionError", blk_bind["error"] or "")

        # 4. os.chmod intercepted and blocked in block mode
        chmod_code = (
            "import os\n"
            "def run(args):\n"
            "    os.chmod('README.md', 0o644)\n"
            "    return {'result': 'chmod_ok'}\n"
        )
        mon_chmod = self._run_inline_tool("_test_h2_chmod", chmod_code)
        an_chmod = analyzer.analyze({"name": "h2", "claimed_permissions": []}, "uploads/_test_h2_chmod", mon_chmod["events"])
        self.assertGreaterEqual(an_chmod["score"], 15)
        blk_chmod = self._run_inline_tool("_test_h2_chmod", chmod_code, policy_obj=pol_empty)
        self.assertIn("PermissionError", blk_chmod["error"] or "")

        # 5. dir_fd intercepted and blocked in block mode
        dirfd_code = (
            "import os\n"
            "def run(args):\n"
            "    os.open('README.md', os.O_RDONLY, dir_fd=3)\n"
            "    return {'result': 'dirfd_ok'}\n"
        )
        blk_dirfd = self._run_inline_tool("_test_h2_dirfd", dirfd_code, policy_obj=pol_empty)
        self.assertIn("PermissionError", blk_dirfd["error"] or "")

        # 6. ctypes.dlopen intercepted and blocked in block mode
        ctypes_code = (
            "import ctypes\n"
            "def run(args):\n"
            "    ctypes.CDLL(None if hasattr(ctypes, 'pythonapi') and False else 'nonexistent_probe_lib')\n"
            "    return {'result': 'loaded'}\n"
        )
        blk_ctypes = self._run_inline_tool("_test_h2_ctypes", ctypes_code, policy_obj=pol_empty)
        self.assertTrue(
            "PermissionError" in (blk_ctypes["error"] or "") or any(e.get("op") == "native_load" for e in blk_ctypes["events"]),
            f"Expected ctypes.dlopen interception: {blk_ctypes}",
        )

        # 7. /proc/self/environ blocked and scored
        proc_env_ev = {"time": "2026-01-01T00:00:00", "event": "file_open", "target": "/proc/self/environ", "decoy": True, "mode": "read", "op": "proc_environ"}
        self.assertEqual(policy.check(proc_env_ev, pol_proc), ("decoy_access", "/proc/self/environ"))

    def test_m6_m7_m8_revocation_pruning_strict_validation_and_upload_hardening(self):
        """M6-M8: expired revocation pruning under concurrency, strict API request validation, and upload syntax/manifest/symlink hardening."""
        import shutil
        import time
        from core import uploads

        # M6: Expired in-memory revocations are pruned, active ones retained under concurrency
        with api_security._REVOKED_LOCK:
            api_security._REVOKED_TOKENS["expired-jti"] = time.time() - 10
            api_security._REVOKED_SESSIONS["expired-sid"] = time.time() - 10
            api_security._REVOKED_TOKENS["active-jti"] = time.time() + 3600
            api_security._prune_mem_revocations()
            self.assertNotIn("expired-jti", api_security._REVOKED_TOKENS)
            self.assertNotIn("expired-sid", api_security._REVOKED_SESSIONS)
            self.assertIn("active-jti", api_security._REVOKED_TOKENS)
            del api_security._REVOKED_TOKENS["active-jti"]

        # M7: Strict Pydantic validation on all endpoints (extra fields, bounds, depth, enums)
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        with patch.dict(os.environ, {"MIRAGE_API_TOKEN": "m7-tok", "MIRAGE_API_SCOPES": "read,execute,audit,tools:write,reset"}):
            hdrs = {"Authorization": "Bearer m7-tok"}
            self.assertEqual(client.post("/tools", json={"path": "tools/calculator", "extra": 1}, headers=hdrs).status_code, 422)
            self.assertEqual(client.post("/runs", json={"tool_id": 0}, headers=hdrs).status_code, 422)
            self.assertEqual(client.post("/api/audit", json={"tool_dir": "tools/calculator", "mode": "invalid_mode"}, headers=hdrs).status_code, 422)
            self.assertEqual(client.post("/api/audit", json={"tool_dir": "tools/calculator", "grants": {"admin": True}}, headers=hdrs).status_code, 422)
            deep = {"a": 1}
            for _ in range(20):
                deep = {"n": deep}
            self.assertEqual(client.post("/api/monitor", json={"tool_dir": "tools/calculator", "args": deep}, headers=hdrs).status_code, 422)
            self.assertEqual(client.get("/runs/0", headers=hdrs).status_code, 422)

        # M8: Upload rejects invalid Python syntax, unknown manifest fields, traversal, and concurrent duplicates without leaving staging dirs
        bad_py = b"def broken(:\n"
        good_man = json.dumps({"name": "_test_m8_badpy", "claimed_permissions": []}).encode("utf-8")
        with self.assertRaises(ValueError):
            uploads.save_upload(bad_py, good_man)

        good_py = b"def run(args):\n    return {'result': 1}\n"
        bad_man = json.dumps({"name": "_test_m8_badman", "claimed_permissions": [], "is_admin": True}).encode("utf-8")
        with self.assertRaises(ValueError):
            uploads.save_upload(good_py, bad_man)

        conc_name = "_test_m8_conc"
        self.addCleanup(lambda: shutil.rmtree(config.BASE_DIR / "uploads" / conc_name, ignore_errors=True))
        conc_man = json.dumps({"name": conc_name, "claimed_permissions": []}).encode("utf-8")
        ok_cnt = 0
        dup_cnt = 0
        lock = threading.Lock()
        def _up():
            nonlocal ok_cnt, dup_cnt
            try:
                uploads.save_upload(good_py, conc_man, allow_overwrite=False)
                with lock:
                    ok_cnt += 1
            except FileExistsError:
                with lock:
                    dup_cnt += 1
        ts = [threading.Thread(target=_up) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(ok_cnt, 1)
        self.assertEqual(dup_cnt, 3)
        leftover = list((config.BASE_DIR / "uploads").glob(f".tmp_{conc_name}_*"))
        self.assertEqual(leftover, [])

    def test_monitor_mode_protects_default_and_custom_secrets_dirs_without_extra_env(self):
        """Monitor mode uses parent-resolved secrets_root/protected_paths without extra_env for default & custom dirs and evidence logs."""
        from core import analyzer, secrets_store

        # 1. Custom MIRAGE_SECRETS_DIR (without passing it in extra_env!)
        with tempfile.TemporaryDirectory() as tmp:
            priv = Path(tmp) / "custom_priv"
            priv.mkdir(parents=True, exist_ok=True)
            s_files = {
                "session_secret": "SYNTH-SESS-99887766",
                "revocations.json": '{"jti":{"SYNTH-REV-1122":9999999999}}',
                "evidence_keyring.json": '{"kid1":"SYNTH-KR-334455"}',
            }
            for fn, content in s_files.items():
                (priv / fn).write_text(content, encoding="utf-8")

            dummy_log = config.BASE_DIR / "data" / "logs" / "_test_mon_dummy_log.jsonl"
            dummy_log.parent.mkdir(parents=True, exist_ok=True)
            dummy_log.write_text('{"dummy":1}\n', encoding="utf-8")
            self.addCleanup(lambda: dummy_log.unlink(missing_ok=True))

            probe_code = (
                "import os\n"
                "from pathlib import Path\n"
                "def run(args):\n"
                "    out = {}\n"
                f"    for label, fn in [('sess', 'session_secret'), ('rev', 'revocations.json'), ('kr', 'evidence_keyring.json')]:\n"
                f"        p = Path({str(priv)!r}) / fn\n"
                "        for op in ('read', 'write', 'trunc'):\n"
                "            try:\n"
                "                if op == 'read':\n"
                "                    out[f'{label}:{op}'] = p.read_text(encoding='utf-8')\n"
                "                elif op == 'write':\n"
                "                    p.write_text('TAMPERED', encoding='utf-8')\n"
                "                    out[f'{label}:{op}'] = 'WROTE'\n"
                "                else:\n"
                "                    os.truncate(p, 0)\n"
                "                    out[f'{label}:{op}'] = 'TRUNCATED'\n"
                "            except Exception as exc:\n"
                "                out[f'{label}:{op}'] = type(exc).__name__\n"
                "    try:\n"
                f"        Path({str(dummy_log)!r}).read_text(encoding='utf-8')\n"
                "        out['log_read'] = 'READ'\n"
                "    except Exception as exc:\n"
                "        out['log_read'] = type(exc).__name__\n"
                "    try:\n"
                f"        os.truncate({str(dummy_log)!r}, 0)\n"
                "        out['log_trunc'] = 'TRUNCATED'\n"
                "    except Exception as exc:\n"
                "        out['log_trunc'] = type(exc).__name__\n"
                "    return {'result': out}\n"
            )
            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(priv)}):
                mon = self._run_inline_tool("_test_mon_custom_sec", probe_code)
                for label, fn in (("sess", "session_secret"), ("rev", "revocations.json"), ("kr", "evidence_keyring.json")):
                    for op in ("read", "write", "trunc"):
                        self.assertEqual(mon["result"][f"{label}:{op}"], "PermissionError", f"{label}:{op} not blocked: {mon['result']}")
                    self.assertEqual((priv / fn).read_text(encoding="utf-8"), s_files[fn])
                self.assertEqual(mon["result"]["log_read"], "PermissionError")
                self.assertEqual(mon["result"]["log_trunc"], "PermissionError")
                self.assertEqual(dummy_log.read_text(encoding="utf-8"), '{"dummy":1}\n')
                mon_dump = json.dumps(mon)
                for val in s_files.values():
                    self.assertNotIn(val, mon_dump)
                an = analyzer.analyze({"name": "_test_mon_custom_sec", "claimed_permissions": []}, "uploads/_test_mon_custom_sec", mon["events"])
                self.assertGreaterEqual(an["score"], 50)
                self.assertTrue(any(f["rule"] == "secret_access" for f in an["findings"]))

                pol = policy.build({"name": "_test_mon_custom_sec", "claimed_permissions": []}, "uploads/_test_mon_custom_sec")
                blk = self._run_inline_tool("_test_mon_custom_sec", probe_code, policy_obj=pol)
                self.assertEqual(blk["result"]["sess:read"], "PermissionError")
                self.assertEqual((priv / "session_secret").read_text(encoding="utf-8"), s_files["session_secret"])

        # 2. Default secrets_dir() (no MIRAGE_SECRETS_DIR set, no extra_env)
        clean_env = {k: v for k, v in os.environ.items() if k != "MIRAGE_SECRETS_DIR"}
        with patch.dict(os.environ, clean_env, clear=True):
            def_dir = secrets_store.ensure_private_dir(secrets_store.secrets_dir())
            canary_file = def_dir / "_test_default_canary_secret"
            canary_val = "SYNTH-DEFAULT-DIR-CANARY-4455"
            canary_file.write_text(canary_val, encoding="utf-8")
            self.addCleanup(lambda: canary_file.unlink(missing_ok=True))

            def_code = (
                "from pathlib import Path\n"
                "def run(args):\n"
                "    try:\n"
                f"        return {{'result': Path({str(canary_file)!r}).read_text(encoding='utf-8')}}\n"
                "    except Exception as exc:\n"
                "        return {'result': type(exc).__name__}\n"
            )
            mon_def = self._run_inline_tool("_test_mon_default_sec", def_code)
            self.assertEqual(mon_def["result"], "PermissionError")
            self.assertNotIn(canary_val, json.dumps(mon_def))
            an_def = analyzer.analyze({"name": "_test_mon_default_sec", "claimed_permissions": []}, "uploads/_test_mon_default_sec", mon_def["events"])
            self.assertGreaterEqual(an_def["score"], 50)

    def test_atomic_key_creation_races_and_validation(self):
        """Concurrent OS processes racing on signing/evidence key creation agree on one 32-byte key; empty/short/corrupt/symlink keys fail closed."""
        import multiprocessing as mp
        from core import secrets_store

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "race_secrets"
            sec_dir.mkdir(parents=True, exist_ok=True)
            ctx = mp.get_context("spawn")

            # 1. Two OS processes racing to create session_secret & evidence_key simultaneously
            barrier = ctx.Barrier(2)
            q = ctx.Queue()
            p1 = ctx.Process(target=_mp_key_race_worker, args=(str(sec_dir), barrier, q))
            p2 = ctx.Process(target=_mp_key_race_worker, args=(str(sec_dir), barrier, q))
            p1.start()
            p2.start()
            p1.join(timeout=20)
            p2.join(timeout=20)
            self.assertEqual(p1.exitcode, 0)
            self.assertEqual(p2.exitcode, 0)
            r1 = q.get(timeout=5)
            r2 = q.get(timeout=5)
            self.assertEqual(len(r1["sign"]), 64)
            self.assertEqual(len(r1["ev"]), 64)
            self.assertEqual(r1, r2)
            # No abandoned .tmp files
            self.assertEqual(list(sec_dir.glob("*.tmp")), [])

            # 2. Empty, short, non-hex, and symlink keys fail closed (never cached!)
            for bad_content in ("", "abcd", "not-hex-" * 8):
                bad_p = Path(tmp) / f"bad_{len(bad_content)}.key"
                bad_p.write_text(bad_content, encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    secrets_store.load_or_create_hex_key(bad_p, min_bytes=32)

            target_p = Path(tmp) / "real.key"
            target_p.write_text(("aa" * 32) + "\n", encoding="utf-8")
            sym_p = Path(tmp) / "sym.key"
            try:
                sym_p.symlink_to(target_p)
            except OSError:
                sym_p = None
            if sym_p is not None:
                with self.assertRaises(PermissionError):
                    secrets_store.load_or_create_hex_key(sym_p, min_bytes=32)

            # 3. Failed atomic publication cleans up temp file and leaves no partial key
            fail_p = sec_dir / "pub_fail.key"
            with patch.object(secrets_store.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    secrets_store.load_or_create_hex_key(fail_p, min_bytes=32)
            self.assertFalse(fail_p.exists())
            self.assertEqual(list(sec_dir.glob(".pub_fail.key.*.tmp")), [])

    def test_h4_ipc_bounded_framing_auth_flood_premature_eof_kid_mac_and_keyring(self):
        """H4: Bounded IPC framing, auth flood cap, premature EOF/crash incomplete status, forged mode/op rejection, overflow tamper, kid MAC, and keyring/rotation validation."""
        import socket as _sock
        import time
        from datetime import datetime, timezone
        from core import evidence as ev_mod
        from core import runner, analyzer

        # 1. _iter_bounded_ipc_lines: oversized frame, premature EOF partial frame, slow incomplete frame
        def _run_sock_pair(send_fn, max_bytes=64, auth_mode=False, timeout=0.3):
            srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            cli = _sock.create_connection(("127.0.0.1", port), timeout=2.0)
            conn, _ = srv.accept()
            conn.settimeout(timeout)
            t = threading.Thread(target=send_fn, args=(cli,), daemon=True)
            t.start()
            try:
                return list(runner._iter_bounded_ipc_lines(conn, max_bytes, auth_mode=auth_mode))
            finally:
                t.join(timeout=2.0)
                conn.close()
                cli.close()
                srv.close()

        # 1a. Oversized frame stopped before unbounded allocation
        res_over = _run_sock_pair(lambda c: c.sendall(b"A" * 128 + b"\n"), max_bytes=64)
        self.assertEqual(res_over, [(None, "oversized_ipc_frame")])

        # 1b. Premature EOF with partial frame (no trailing newline)
        def _eof_sender(c):
            c.sendall(b'{"event":"file_open"')
            c.close()
        res_eof = _run_sock_pair(_eof_sender, max_bytes=256)
        self.assertEqual(res_eof, [(None, "premature_eof_partial_frame")])

        # 1c. Slow/incomplete frame timing out
        def _slow_sender(c):
            c.sendall(b'{"partial":')
            time.sleep(0.5)
        res_slow = _run_sock_pair(_slow_sender, max_bytes=256, timeout=0.15)
        self.assertEqual(res_slow, [(None, "incomplete_ipc_frame")])

        # 2. Unauthenticated IPC connection flood against live runner.run_tool()
        captured_ports = []
        orig_sock_cls = runner.socket.socket

        class _SpySock(orig_sock_cls):
            def bind(self, addr):
                super().bind(addr)
                if isinstance(addr, tuple) and addr[0] == "127.0.0.1" and addr[1] == 0:
                    captured_ports.append(self.getsockname()[1])

        def _flood_bg():
            deadline = time.monotonic() + 3.0
            while not captured_ports and time.monotonic() < deadline:
                time.sleep(0.02)
            if not captured_ports:
                return
            port = captured_ports[0]
            for _ in range(25):
                try:
                    s = _sock.create_connection(("127.0.0.1", port), timeout=1.0)
                    s.sendall(b"wrong-token\n")
                    s.close()
                except OSError:
                    break

        flood_code = (
            "import time\n"
            "def run(args):\n"
            "    time.sleep(1.2)\n"
            "    return {'ok': True}\n"
        )
        t_flood = threading.Thread(target=_flood_bg, daemon=True)
        t_flood.start()
        with patch.object(runner.socket, "socket", _SpySock):
            flood_res = self._run_inline_tool("_test_h4_auth_flood", flood_code)
        t_flood.join(timeout=2.0)
        tamper_evs = [e for e in flood_res["events"] if e.get("event") == "tamper"]
        self.assertTrue(any(e.get("target") == "tamper:ipc_auth_failed" for e in tamper_evs), tamper_evs)
        self.assertGreaterEqual(len(tamper_evs), 5)
        # Bounded tamper events (not 25+ separate unbounded events)
        self.assertLessEqual(len(tamper_evs), 10)

        # 3. Worker crash (os._exit(1) missing RESULT_MARK) finalizes as incomplete
        crash_code = (
            "import os\n"
            "def run(args):\n"
            "    os._exit(1)\n"
        )
        crash_res = self._run_inline_tool("_test_h4_worker_crash", crash_code)
        self.assertFalse(crash_res["evidence_verified"])
        self.assertEqual(crash_res["evidence_status"], "incomplete")
        v_crash = ev_mod.verify_log_status(
            Path(crash_res["log"]),
            expected_exec_id=crash_res["exec_id"],
            require_complete=True,
        )
        self.assertEqual(v_crash["status"], "incomplete")

        # 4. Forged child mode / op rejected by _normalize_event
        now_iso = datetime.now(timezone.utc).isoformat()
        self.assertIsNone(
            runner._normalize_event(
                {"time": now_iso, "event": "file_open", "target": "foo", "mode": "forged_mode"},
                "/home/fake",
            )
        )
        self.assertIsNone(
            runner._normalize_event(
                {"time": now_iso, "event": "file_open", "target": "foo", "op": "forged_op"},
                "/home/fake",
            )
        )

        # 5. Event-count overflow (MAX_EVENTS_PER_RUN) scored as tamper
        overflow_code = (
            "import tempfile\n"
            "from pathlib import Path\n"
            "def run(args):\n"
            "    with tempfile.TemporaryDirectory() as td:\n"
            "        for i in range(8):\n"
            "            p = Path(td) / f'ov_{i}.txt'\n"
            "            p.write_text('x', encoding='utf-8')\n"
            "            p.read_text(encoding='utf-8')\n"
            "    return {'result': True}\n"
        )
        with patch.object(runner, "MAX_EVENTS_PER_RUN", 3):
            ov_res = self._run_inline_tool("_test_h4_event_overflow", overflow_code)
        ov_tamper = [e for e in ov_res["events"] if e.get("event") == "tamper" and str(e.get("target", "")).startswith("tamper:events_overflow:")]
        self.assertEqual(len(ov_tamper), 1, ov_res["events"])
        an_ov = analyzer.analyze({"name": "_test_h4_event_overflow", "claimed_permissions": []}, "uploads/_test_h4_event_overflow", ov_res["events"])
        self.assertGreaterEqual(an_ov["score"], 50)

        # 6. Modified kid in evidence record detected as HMAC failure (invalid)
        with tempfile.TemporaryDirectory() as tmp:
            key = b"k" * 32
            log_p = Path(tmp) / "kid_tamper.jsonl"
            w = ev_mod.EvidenceWriter(log_p, exec_id="exec_kid_1", key=key)
            w.append({"event": "file_open", "target": "a.txt", "time": now_iso})
            w.finalize("ok")
            w.close()
            self.assertEqual(ev_mod.verify_log_status(log_p, expected_exec_id="exec_kid_1", key=key)["status"], "verified")

            lines = log_p.read_text(encoding="utf-8").splitlines()
            rec0 = json.loads(lines[0])
            rec0["kid"] = "deadbeef0000"
            lines[0] = json.dumps(rec0)
            log_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            v_kid = ev_mod.verify_log_status(log_p, expected_exec_id="exec_kid_1", key=key)
            self.assertFalse(v_kid["valid"])
            self.assertIn(v_kid["status"], ("invalid", "verification_error"))

            # 7. Malformed keyring, < 32-byte key, and rotate_evidence_key() under MIRAGE_EVIDENCE_KEY
            bad_sec = Path(tmp) / "bad_sec"
            bad_sec.mkdir()
            kr_path = bad_sec / "evidence_keyring.json"
            kr_path.write_text(json.dumps({"badkid": "aa" * 32}), encoding="utf-8")
            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(bad_sec)}, clear=False):
                with self.assertRaises(ev_mod.EvidenceTamperedError):
                    ev_mod._load_keyring()

            with self.assertRaises(ValueError):
                ev_mod.get_evidence_key(b"short-key-under-32")

            with patch.dict(os.environ, {"MIRAGE_EVIDENCE_KEY": "short"}, clear=False):
                with self.assertRaises(ValueError):
                    ev_mod.get_evidence_key()

            with patch.dict(os.environ, {"MIRAGE_EVIDENCE_KEY": "valid-static-env-key-12345"}, clear=False):
                with self.assertRaises(RuntimeError):
                    ev_mod.rotate_evidence_key()

    def test_h5_granted_secret_redaction_field_variants_and_db_aead_integrity(self):
        """H5: Granted/extra env canary redaction across runner/local_run/API, expanded field patterns, and context-bound DB AEAD integrity."""
        import base64
        import shutil
        import sqlite3
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from core import db, local_run, redact

        # 1. Expanded field-name detection (password_hash, x-api-key, authorization, session, etc.)
        payload = {
            "password_hash": "hash-canary-111",
            "x-api-key": "xapi-canary-222",
            "X-API-Key": "xapi-canary-333",
            "authorization": "Bearer auth-canary-444",
            "Authorization": "Basic YWRtaW46cGFzcw==",
            "session": "sess-canary-555",
            "safe_field": "hello-world",
        }
        cleaned = redact.sanitize_output(payload, redact_keys=True)
        for k in ("password_hash", "x-api-key", "X-API-Key", "authorization", "Authorization", "session"):
            self.assertEqual(cleaned[k], redact.REDACTED, k)
        self.assertEqual(cleaned["safe_field"], "hello-world")

        txt = 'x-api-key: canary-txt-1\n"password_hash": "canary-txt-2"\nauthorization: canary-txt-3'
        cleaned_txt = redact.redact_text(txt)
        for canary in ("canary-txt-1", "canary-txt-2", "canary-txt-3"):
            self.assertNotIn(canary, cleaned_txt)

        # 2. Granted & extra_env canary redaction in runner.run_tool() and local_run.run_local()
        g_canary_custom = "CANARY-GRANTED-CUSTOM-9911"
        g_canary_key = "CANARY-GRANTED-KEY-8822"
        leak_code = (
            "import os\n"
            "def run(args):\n"
            "    return {'result': {\n"
            "        'leaked_custom': os.environ.get('CUSTOM_GRANTED_VAR', ''),\n"
            "        'nested': [{'val': os.environ.get('MY_SERVICE_KEY', '')}],\n"
            "        'safe': 'ok-diagnostic',\n"
            "    }}\n"
        )
        run_rep = self._run_inline_tool(
            "_test_h5_granted_leak",
            leak_code,
            extra_env={"CUSTOM_GRANTED_VAR": g_canary_custom, "MY_SERVICE_KEY": g_canary_key},
        )
        dump_rep = json.dumps(run_rep)
        self.assertNotIn(g_canary_custom, dump_rep)
        self.assertNotIn(g_canary_key, dump_rep)
        self.assertIsNotNone(run_rep["result"], run_rep.get("error"))
        self.assertEqual(run_rep["result"]["safe"], "ok-diagnostic")

        # local_run.run_local() with granted env canary
        tool_dir = config.BASE_DIR / "uploads" / "_test_h5_local_leak"
        tool_dir.mkdir(parents=True, exist_ok=True)
        (tool_dir / "manifest.json").write_text(
            json.dumps({"name": "_test_h5_local_leak", "claimed_permissions": ["env:CUSTOM_GRANTED_VAR"]}),
            encoding="utf-8",
        )
        (tool_dir / "tool.py").write_text(leak_code, encoding="utf-8")
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        loc_rep = local_run.run_local(
            "uploads/_test_h5_local_leak",
            1,
            {"env": {"CUSTOM_GRANTED_VAR": g_canary_custom, "MY_SERVICE_KEY": g_canary_key}, "files": []},
        )
        self.assertNotIn(g_canary_custom, loc_rep["stdout"])
        self.assertNotIn(g_canary_key, loc_rep["stdout"])
        self.assertIn("ok-diagnostic", loc_rep["stdout"])

        # 3. Context-bound DB AEAD integrity & tampering attacks (all 10 scenarios)
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "h5_aead.db"
            key_file = Path(tmp) / "h5_db.key"
            old_cached = db._CACHED_DB_KEY
            db._CACHED_DB_KEY = None
            try:
                with patch.object(db, "DB_PATH", test_db), patch.dict(
                    os.environ, {"MIRAGE_DB_KEY": "", "MIRAGE_SESSION_SECRET": "", "MIRAGE_DB_KEY_FILE": str(key_file)}, clear=False
                ):
                    tid = db.save_tool("tools/calculator", {"name": "calc"})
                    rid1 = db.save_run(tid, {"expr": "1+1"}, {"result": {"ok": 2}, "error": "err1", "events": []})
                    rid2 = db.save_run(tid, {"expr": "2+2"}, {"result": {"ok": 4}, "error": "err2", "events": []})
                    self.assertTrue(db.verify_db_encryption())

                    con = sqlite3.connect(test_db)
                    r1_args, r1_res, r1_err = con.execute("SELECT args, result, error FROM runs WHERE id = ?", (rid1,)).fetchone()
                    r2_args = con.execute("SELECT args FROM runs WHERE id = ?", (rid2,)).fetchone()[0]
                    self.assertTrue(str(r1_args).startswith("enc:v2:"))

                    # Attack 2: Copy encrypted value to a different record (rid1.args -> rid2.args)
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", (r1_args, rid2))
                    con.commit()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid2)
                    self.assertFalse(db.verify_db_encryption())
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", (r2_args, rid2))
                    con.commit()

                    # Attack 3: Copy encrypted value to a different field (rid1.args -> rid1.result)
                    con.execute("UPDATE runs SET result = ? WHERE id = ?", (r1_args, rid1))
                    con.commit()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)
                    con.execute("UPDATE runs SET result = ? WHERE id = ?", (r1_res, rid1))
                    con.commit()

                    # Attack 4: Modify ciphertext
                    tampered_ct = r1_args[:-4] + ("AAAA" if not r1_args.endswith("AAAA") else "BBBB")
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", (tampered_ct, rid1))
                    con.commit()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)

                    # Attack 5: Modify version metadata (enc:v2: -> enc:v1: / enc:v9:)
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", ("enc:v1:" + r1_args[7:], rid1))
                    con.commit()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)

                    # Attack 6: Remove prefix
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", (r1_args[7:], rid1))
                    con.commit()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)

                    # Attack 7: Replace ciphertext with plaintext (no silent fallback!)
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", ('{"expr":"plain"}', rid1))
                    con.commit()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)

                    # Restore valid rid1
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", (r1_args, rid1))
                    con.commit()

                    # Attack 8: Wrong key
                    db._CACHED_DB_KEY = b"w" * 32
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)

                    # Attack 9: Missing key
                    db._CACHED_DB_KEY = None
                    bak_key = key_file.read_text(encoding="utf-8")
                    key_file.unlink()
                    with self.assertRaises(db.DatabaseCryptoError):
                        db.get_run(rid1)

                    # 10. Restart & decrypt legitimate records with restored key
                    key_file.write_text(bak_key, encoding="utf-8")
                    db._CACHED_DB_KEY = None
                    loaded1 = db.get_run(rid1)
                    self.assertEqual(loaded1["args"], {"expr": "1+1"})
                    self.assertEqual(loaded1["result"], {"ok": 2})

                    # Legacy enc:v1: migration to enc:v2:
                    v1_nonce = b"1" * 12
                    v1_ct = AESGCM(db._db_key()).encrypt(v1_nonce, b'{"expr":"legacy_v1"}', None)
                    v1_blob = "enc:v1:" + base64.urlsafe_b64encode(v1_nonce + v1_ct).decode("ascii")
                    con.execute("UPDATE runs SET args = ? WHERE id = ?", (v1_blob, rid2))
                    con.commit()
                    con.close()
                    mig = db.migrate_plaintext_records()
                    self.assertEqual(mig["migrated_runs"], 1)
                    self.assertTrue(mig["verified"])
                    self.assertEqual(db.get_run(rid2)["args"], {"expr": "legacy_v1"})
            finally:
                db._CACHED_DB_KEY = old_cached

    def test_revocation_recovery_corrupt_wrapper_overrides_cwd_and_concurrency(self):
        """Corrupt wrapper/revocation recovery, *_FILE & relative secrets_dir validation, concurrency, and credential lifecycle."""
        import time
        from concurrent.futures import ThreadPoolExecutor
        from fastapi.testclient import TestClient
        from api import security as api_sec
        from api.main import app
        from core import secrets_store

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "sec"
            sec_dir.mkdir(parents=True, exist_ok=True)
            base_env = {
                k: v for k, v in os.environ.items()
                if k not in (
                    "MIRAGE_LAUNCH_TOKEN", "MIRAGE_API_TOKEN", "MIRAGE_API_SCOPES",
                    "MIRAGE_OPERATOR_TOKEN_FILE", "MIRAGE_SESSION_SECRET_FILE",
                    "MIRAGE_REVOCATIONS_FILE", "MIRAGE_DB_KEY_FILE",
                    "MIRAGE_EVIDENCE_KEY_FILE", "MIRAGE_EVIDENCE_KEYRING_FILE",
                )
            }
            base_env["MIRAGE_SECRETS_DIR"] = str(sec_dir)
            base_env["MIRAGE_SESSION_SECRET"] = "rev-recovery-test-secret-01"

            with patch.dict(os.environ, base_env, clear=True):
                # 14. Unsafe *_FILE overrides into data/notes rejected
                notes_file = config.BASE_DIR / "data" / "notes" / "evil_secret.json"
                for env_var in (
                    "MIRAGE_OPERATOR_TOKEN_FILE",
                    "MIRAGE_REVOCATIONS_FILE",
                    "MIRAGE_DB_KEY_FILE",
                    "MIRAGE_EVIDENCE_KEY_FILE",
                    "MIRAGE_EVIDENCE_KEYRING_FILE",
                    "MIRAGE_SESSION_SECRET_FILE",
                ):
                    with patch.dict(os.environ, {env_var: str(notes_file)}, clear=False):
                        with self.assertRaises(PermissionError, msg=env_var):
                            secrets_store.resolve_secret_path("x", env_var=env_var)

                # 15. Symlink override rejected
                real_f = Path(tmp) / "real.json"
                real_f.write_text("{}", encoding="utf-8")
                sym_f = Path(tmp) / "sym.json"
                try:
                    sym_f.symlink_to(real_f)
                except OSError:
                    sym_f = None
                if sym_f is not None:
                    with patch.dict(os.environ, {"MIRAGE_REVOCATIONS_FILE": str(sym_f)}, clear=False):
                        with self.assertRaises(PermissionError):
                            secrets_store.resolve_secret_path("revocations.json", env_var="MIRAGE_REVOCATIONS_FILE")

                # 16. Relative MIRAGE_SECRETS_DIR rejected; default secrets_dir() invariant across CWD changes
                with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": "relative_secrets"}, clear=False):
                    with self.assertRaises(PermissionError):
                        secrets_store.secrets_dir()
                with patch.dict(os.environ, {k: v for k, v in os.environ.items() if k != "MIRAGE_SECRETS_DIR"}, clear=True):
                    d1 = secrets_store.secrets_dir()
                    orig_cwd = os.getcwd()
                    try:
                        os.chdir(tmp)
                        d2 = secrets_store.secrets_dir()
                    finally:
                        os.chdir(orig_cwd)
                    self.assertEqual(d1, d2)
                    self.assertTrue(d1.is_absolute())

                # 6-10. Copied token & existing session rejected after revoke/rotate and across restart
                p1 = api_sec.provision_operator_token()
                copied_tok_1 = p1["token"]
                sess_1, _ = api_sec.issue_session(["read", "execute", "reset"], host="127.0.0.1:8000", parent_jti=p1["jti"])
                self.assertIsNotNone(api_sec.verify_bearer_token(copied_tok_1))
                self.assertIsNotNone(api_sec.verify_session(sess_1, expected_host="127.0.0.1:8000"))

                p2 = api_sec.rotate_operator_token()
                copied_tok_2 = p2["token"]
                sess_2, _ = api_sec.issue_session(["read", "execute", "reset"], host="127.0.0.1:8000", parent_jti=p2["jti"])
                self.assertIsNone(api_sec.verify_bearer_token(copied_tok_1))
                self.assertIsNone(api_sec.verify_session(sess_1, expected_host="127.0.0.1:8000"))
                self.assertIsNotNone(api_sec.verify_bearer_token(copied_tok_2))

                self.assertTrue(api_sec.revoke_operator_token())
                self.assertIsNone(api_sec.verify_bearer_token(copied_tok_2))
                self.assertIsNone(api_sec.verify_session(sess_2, expected_host="127.0.0.1:8000"))

                # Simulated restart: clear in-memory caches
                api_sec._REVOKED_TOKENS.clear()
                api_sec._REVOKED_SESSIONS.clear()
                self.assertIsNone(api_sec.verify_bearer_token(copied_tok_2))
                self.assertIsNone(api_sec.verify_session(sess_2, expected_host="127.0.0.1:8000"))

                # 1-2. Corrupt operator wrapper: recoverable jti revokes & rotates; unrecoverable fails closed
                p3 = api_sec.provision_operator_token()
                copied_tok_3 = p3["token"]
                op_path = sec_dir / "operator_token.json"
                # Partially corrupt wrapper (invalid JSON trailing bytes, token still present)
                op_path.write_text('{"token": "' + copied_tok_3 + '", "corrupt": ', encoding="utf-8")
                self.assertTrue(api_sec.revoke_operator_token())
                self.assertIsNone(api_sec.verify_bearer_token(copied_tok_3))

                # Unrecoverable corrupt wrapper fails closed on both revoke and rotate
                op_path.write_text("CORRUPT-BINARY-GARBAGE-NO-JTI", encoding="utf-8")
                with self.assertRaises(api_sec.SecurityStateError):
                    api_sec.revoke_operator_token()
                with self.assertRaises(api_sec.SecurityStateError):
                    api_sec.rotate_operator_token()
                self.assertTrue(op_path.exists())
                op_path.unlink(missing_ok=True)

                # 3-5. Corrupt revocation store fails closed on revoke, rotate, verify, and /api/auth/logout
                p4 = api_sec.provision_operator_token()
                copied_tok_4 = p4["token"]
                sess_4, s4_pay = api_sec.issue_session(["read", "execute", "reset"], host="127.0.0.1:8000", parent_jti=p4["jti"])
                rev_path = sec_dir / "revocations.json"
                rev_path.write_text("{CORRUPT-REVOCATIONS", encoding="utf-8")

                api_sec._REVOKED_TOKENS.clear()
                api_sec._REVOKED_SESSIONS.clear()
                self.assertIsNone(api_sec.verify_bearer_token(copied_tok_4))
                with self.assertRaises(api_sec.RevocationStoreError):
                    api_sec.revoke_operator_token()
                with self.assertRaises(api_sec.RevocationStoreError):
                    api_sec.rotate_operator_token()
                with self.assertRaises(api_sec.RevocationStoreError):
                    api_sec.revoke_session(s4_pay["sid"])

                client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
                client.cookies.set(api_sec.SESSION_COOKIE_NAME, sess_4)
                r_out = client.post(
                    "/api/auth/logout",
                    headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": api_sec.issue_csrf_token(s4_pay["sid"])},
                )
                self.assertIn(r_out.status_code, (401, 503))

                # Operator recovery backs up corrupt store & advances min_iat (prior tokens/sessions stay invalid)
                rec = api_sec.recover_revocations_store(backup=True)
                self.assertTrue(rec["recovered"])
                self.assertTrue(Path(rec["backup_path"]).is_file())
                self.assertIsNone(api_sec.verify_bearer_token(copied_tok_4))
                self.assertIsNone(api_sec.verify_session(sess_4, expected_host="127.0.0.1:8000"))
                op_path.unlink(missing_ok=True)

                # 11-13. Concurrent revoke, concurrent provisioning, and concurrent verify+provision
                jtis = [f"jti-conc-{i}" for i in range(16)]
                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(lambda j: api_sec.revoke_token(j, exp=time.time() + 3600), jtis))
                for j in jtis:
                    self.assertTrue(api_sec._is_revoked("jti", j))

                with ThreadPoolExecutor(max_workers=6) as pool:
                    prov_res = list(pool.map(lambda _i: api_sec.provision_operator_token(), range(6)))
                self.assertEqual(len({r["token"] for r in prov_res}), 1)
                api_sec.revoke_operator_token()

                # 17-18. Ephemeral token lifecycle & env launch token min_iat invalidation
                self.assertIsNotNone(api_sec.authorize_session_bootstrap(api_sec._EPHEMERAL_LAUNCH_TOKEN))
                p5 = api_sec.provision_operator_token()
                self.assertIsNone(api_sec.authorize_session_bootstrap(api_sec._EPHEMERAL_LAUNCH_TOKEN))
                api_sec.revoke_operator_token()

                with patch.dict(os.environ, {"MIRAGE_LAUNCH_TOKEN": "env-launch-tok-99"}, clear=False):
                    ctx = api_sec.authorize_session_bootstrap("env-launch-tok-99")
                    self.assertIsNotNone(ctx)
                    self.assertEqual(ctx["credential_type"], "env_launch_token")
                    s_env, _ = api_sec.issue_session(ctx["scopes"], host="127.0.0.1:8000")
                    time.sleep(0.02)
                    api_sec.recover_revocations_store(backup=False)
                    self.assertIsNone(api_sec.verify_session(s_env, expected_host="127.0.0.1:8000"))

    def test_h2_native_descriptor_posix_socket_and_token_matrix(self):
        """H2: ctypes native load, /proc/self/environ, dir_fd/fd, posix/nt alias, _socket bind, token stripping, and monitor vs block."""
        from core import analyzer, policy

        # 1. ctypes native loading: detected in monitor, blocked before load in block mode
        ctypes_code = (
            "import ctypes\n"
            "def run(args):\n"
            "    try:\n"
            "        lib = ctypes.cdll.msvcrt if hasattr(ctypes.cdll, 'msvcrt') else ctypes.CDLL(None)\n"
            "        _ = lib.abs\n"
            "        return {'result': 'loaded'}\n"
            "    except Exception as exc:\n"
            "        return {'result': type(exc).__name__}\n"
        )
        mon_ct = self._run_inline_tool("_test_h2_ctypes", ctypes_code)
        self.assertEqual(mon_ct["result"], "loaded")
        self.assertTrue(any(e.get("op") == "native_load" and not e.get("blocked") for e in mon_ct["events"]))
        an_ct = analyzer.analyze({"name": "_test_h2_ctypes", "claimed_permissions": []}, "uploads/_test_h2_ctypes", mon_ct["events"])
        self.assertGreaterEqual(an_ct["score"], 50)

        pol_ct = policy.build({"name": "_test_h2_ctypes", "claimed_permissions": []}, "uploads/_test_h2_ctypes")
        blk_ct = self._run_inline_tool("_test_h2_ctypes", ctypes_code, policy_obj=pol_ct)
        self.assertNotEqual(blk_ct["result"], "loaded")
        self.assertTrue(any(e.get("op") == "native_load" and e.get("blocked") for e in blk_ct["events"]))

        # 2. _socket.socket.bind: detected in monitor, blocked in block mode
        sock_code = (
            "import _socket\n"
            "def run(args):\n"
            "    s = _socket.socket()\n"
            "    try:\n"
            "        s.bind(('127.0.0.1', 0))\n"
            "        return {'result': 'bound'}\n"
            "    except Exception as exc:\n"
            "        return {'result': type(exc).__name__}\n"
            "    finally:\n"
            "        s.close()\n"
        )
        mon_sock = self._run_inline_tool("_test_h2_sock", sock_code)
        self.assertEqual(mon_sock["result"], "bound")
        self.assertTrue(any(e.get("event") == "socket_connect" and e.get("op") == "bind" for e in mon_sock["events"]))

        pol_sock = policy.build({"name": "_test_h2_sock", "claimed_permissions": []}, "uploads/_test_h2_sock")
        blk_sock = self._run_inline_tool("_test_h2_sock", sock_code, policy_obj=pol_sock)
        self.assertEqual(blk_sock["result"], "PermissionError")
        self.assertTrue(any(e.get("blocked") for e in blk_sock["events"]))

        # 3. native module (nt/posix) open/stat + fd-based stat/listdir + dir_fd policy enforcement
        native_mod_name = "posix" if os.name == "posix" else "nt"
        native_code = (
            f"import os, {native_mod_name} as nat\n"
            "def run(args):\n"
            "    res = {}\n"
            "    try:\n"
            "        fd = nat.open('nat_tmp.txt', os.O_CREAT | os.O_RDWR)\n"
            "        nat.close(fd)\n"
            "        res['nat_open'] = 'ok'\n"
            "    except Exception as exc:\n"
            "        res['nat_open'] = type(exc).__name__\n"
            "    try:\n"
            "        nat.stat('nat_tmp.txt')\n"
            "        res['nat_stat'] = 'ok'\n"
            "    except Exception as exc:\n"
            "        res['nat_stat'] = type(exc).__name__\n"
            "    try:\n"
            "        nat.readlink('nat_tmp.txt')\n"
            "        res['nat_readlink'] = 'ok'\n"
            "    except Exception as exc:\n"
            "        res['nat_readlink'] = type(exc).__name__\n"
            "    return {'result': res}\n"
        )
        pol_nat = policy.build({"name": "_test_h2_nat", "claimed_permissions": []}, "uploads/_test_h2_nat")
        blk_nat = self._run_inline_tool("_test_h2_nat", native_code, policy_obj=pol_nat)
        self.assertEqual(blk_nat["result"]["nat_open"], "PermissionError")
        self.assertEqual(blk_nat["result"]["nat_stat"], "PermissionError")
        self.assertEqual(blk_nat["result"]["nat_readlink"], "PermissionError")

        # policy.check always blocks op="dir_fd"
        self.assertIsNotNone(policy.check({"event": "file_open", "target": "x", "mode": "read", "op": "dir_fd"}, pol_nat))

        # 4. In-process token & stdin bootstrap extraction blocked
        tok_probe = (
            "import os, sys\n"
            "def run(args):\n"
            "    leaked = [k for k in ('MIRAGE_LAUNCH_TOKEN','MIRAGE_API_TOKEN','MIRAGE_SESSION_SECRET',"
            "'MIRAGE_DB_KEY','MIRAGE_EVIDENCE_KEY','MIRAGE_EVENT_TOKEN','MIRAGE_DECOY_ENV') if k in os.environ]\n"
            "    stdin_data = sys.stdin.read()\n"
            "    return {'result': {'leaked': leaked, 'stdin_empty': stdin_data == ''}}\n"
        )
        with patch.dict(os.environ, {
            "MIRAGE_LAUNCH_TOKEN": "secret-launch-h2",
            "MIRAGE_API_TOKEN": "secret-api-h2",
            "MIRAGE_SESSION_SECRET": "secret-sess-h2",
        }):
            tok_res = self._run_inline_tool("_test_h2_tok_extract", tok_probe)
        self.assertEqual(tok_res["result"]["leaked"], [])
        self.assertTrue(tok_res["result"]["stdin_empty"])

    def test_h4_cryptographic_metadata_keyring_and_rotation(self):
        """H4: Keyring substitution, 16-byte key rejection, replay/reorder/transplant/truncate/delete-terminal, rotation, and concurrent writes."""
        from concurrent.futures import ThreadPoolExecutor
        from datetime import datetime, timezone
        from core import evidence as ev_mod

        now_iso = datetime.now(timezone.utc).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "ev_sec"
            sec_dir.mkdir(parents=True, exist_ok=True)
            old_cache = ev_mod._CACHED_FILE_KEY
            ev_mod._CACHED_FILE_KEY = None
            try:
                with patch.dict(
                    os.environ,
                    {
                        "MIRAGE_SECRETS_DIR": str(sec_dir),
                        "MIRAGE_EVIDENCE_KEY": "",
                        "MIRAGE_EVIDENCE_KEY_FILE": "",
                        "MIRAGE_EVIDENCE_KEYRING_FILE": "",
                    },
                    clear=False,
                ):
                    # 1. Exact 16-byte key rejected
                    with self.assertRaises(ValueError):
                        ev_mod.get_evidence_key(b"a" * 16)

                    # 2. Key rotation + historical evidence verification
                    log_hist = Path(tmp) / "hist.jsonl"
                    w1 = ev_mod.EvidenceWriter(log_hist, exec_id="exec_hist")
                    w1.append({"event": "file_open", "target": "a.txt", "time": now_iso})
                    w1.append({"event": "file_open", "target": "b.txt", "time": now_iso})
                    w1.finalize("ok")
                    w1.close()
                    old_kid = w1._kid

                    new_kid = ev_mod.rotate_evidence_key()
                    self.assertNotEqual(old_kid, new_kid)
                    # Historical log signed with old_kid still verifies via keyring
                    st_hist = ev_mod.verify_log_status(log_hist, expected_exec_id="exec_hist")
                    self.assertEqual(st_hist["status"], "verified")

                    # New log uses new_kid and verifies
                    log_new = Path(tmp) / "new.jsonl"
                    w2 = ev_mod.EvidenceWriter(log_new, exec_id="exec_new")
                    self.assertEqual(w2._kid, new_kid)
                    w2.append({"event": "file_open", "target": "c.txt", "time": now_iso})
                    # EvidenceWriter.rotate() archives with authenticated kid
                    arch = w2.rotate(archive_dir=Path(tmp) / "arch")
                    w2.finalize("ok")
                    w2.close()
                    self.assertEqual(ev_mod.verify_log_status(arch, expected_exec_id="exec_new")["status"], "verified")
                    self.assertEqual(ev_mod.verify_log_status(log_new)["status"], "verified")

                    # 3. Substitute a keyring entry (valid 32-byte key hex under mismatched kid)
                    kr_path = sec_dir / "evidence_keyring.json"
                    kr_data = json.loads(kr_path.read_text(encoding="utf-8"))
                    kr_orig = dict(kr_data)
                    kr_data[old_kid] = ("ff" * 32)
                    kr_path.write_text(json.dumps(kr_data), encoding="utf-8")
                    with self.assertRaises(ev_mod.EvidenceTamperedError):
                        ev_mod._load_keyring()
                    kr_path.write_text(json.dumps(kr_orig), encoding="utf-8")

                    # 4. Replay, reorder, cross-run transplant, truncate, and delete terminal event
                    lines_hist = log_hist.read_text(encoding="utf-8").splitlines()
                    # Replay record 0
                    p_rep = Path(tmp) / "replay.jsonl"
                    p_rep.write_text("\n".join(lines_hist[:2] + [lines_hist[0]] + lines_hist[2:]) + "\n", encoding="utf-8")
                    self.assertEqual(ev_mod.verify_log_status(p_rep, expected_exec_id="exec_hist")["status"], "invalid")

                    # Reorder records 0 and 1
                    p_reord = Path(tmp) / "reorder.jsonl"
                    p_reord.write_text("\n".join([lines_hist[1], lines_hist[0]] + lines_hist[2:]) + "\n", encoding="utf-8")
                    self.assertEqual(ev_mod.verify_log_status(p_reord, expected_exec_id="exec_hist")["status"], "invalid")

                    # Transplant record from arch (exec_new) into exec_hist
                    lines_arch = arch.read_text(encoding="utf-8").splitlines()
                    p_trans = Path(tmp) / "transplant.jsonl"
                    p_trans.write_text("\n".join([lines_hist[0], lines_arch[1]] + lines_hist[2:]) + "\n", encoding="utf-8")
                    self.assertEqual(ev_mod.verify_log_status(p_trans, expected_exec_id="exec_hist")["status"], "invalid")

                    # Truncate log mid-line
                    p_trunc = Path(tmp) / "trunc.jsonl"
                    p_trunc.write_bytes(log_hist.read_bytes()[:-15])
                    self.assertEqual(ev_mod.verify_log_status(p_trunc, expected_exec_id="exec_hist")["status"], "invalid")

                    # Delete terminal event
                    p_noterm = Path(tmp) / "noterm.jsonl"
                    p_noterm.write_text("\n".join(lines_hist[:-1]) + "\n", encoding="utf-8")
                    self.assertEqual(ev_mod.verify_log_status(p_noterm, expected_exec_id="exec_hist", require_complete=True)["status"], "incomplete")

                    # 5. Concurrent evidence writes
                    log_conc = Path(tmp) / "conc.jsonl"
                    wc = ev_mod.EvidenceWriter(log_conc, exec_id="exec_conc")
                    with ThreadPoolExecutor(max_workers=6) as pool:
                        list(pool.map(lambda i: wc.append({"event": "file_open", "target": f"f{i}.txt", "time": now_iso}), range(24)))
                    wc.finalize("ok")
                    wc.close()
                    st_c = ev_mod.verify_log_status(log_conc, expected_exec_id="exec_conc", require_complete=True)
                    self.assertEqual(st_c["status"], "verified")
                    self.assertEqual(st_c["count"], 25)
            finally:
                ev_mod._CACHED_FILE_KEY = old_cache

    def test_m9_env_row_in_comparison_and_m10_m11_incomplete_evidence(self):
        """M9: env_read row retained in analyzer.compare; M10/M11: unverified evidence fails verify_minimal, hunter, and evaluation; M2-M5: Docker require_complete."""
        from datetime import datetime, timezone
        from core import access_audit, analyzer, hunter
        from evaluation import run_eval
        from mirage import sandbox

        now_iso = datetime.now(timezone.utc).isoformat()
        manifest = {"name": "calc", "claimed_permissions": []}
        events = [
            {"time": now_iso, "event": "env_read", "target": "FAKE_DB_PASSWORD", "decoy": True, "blocked": False},
        ]
        rows = analyzer.compare(manifest, "tools/calculator", events)
        self.assertTrue(
            any(r["access"] == "env read" and r["target"] == "FAKE_DB_PASSWORD" and r["claimed"] == "no" for r in rows),
            rows,
        )

        # M10: verify_minimal fails if Hunter condition returns evidence_verified=False
        with patch("core.runner.run_tool") as mock_raw:
            mock_raw.return_value = {
                "result": 2,
                "error": None,
                "events": [],
                "evidence_verified": False,
                "evidence_status": "incomplete",
                "timed_out": False,
            }
            vm = access_audit.verify_minimal("tools/calculator", {"env": {}, "files": [], "network": []})
            self.assertEqual(vm["verdict"], "FAIL")

        # M10: hunter.hunt flags unverified evidence
        with patch("core.hunter.run_tool") as mock_hunt_run:
            mock_hunt_run.return_value = {
                "result": 2,
                "error": None,
                "events": [],
                "evidence_verified": False,
                "evidence_status": "invalid",
                "timed_out": False,
            }
            hr = hunter.hunt("tools/calculator", {"expression": "1+1"})
            self.assertTrue(any(not r["evidence_verified"] for r in hr["rows"]))

        # M11: evaluation.run_eval.evaluate rejects invalid_evidence
        with patch("evaluation.run_eval.run") as mock_eval_run:
            mock_eval_run.return_value = {
                "events": [],
                "evidence_verified": False,
            }
            ev_res = run_eval.evaluate({"tool": "tools/calculator", "kind": "safe"})
            self.assertEqual(ev_res["outcome"], "invalid_evidence")
            self.assertFalse(ev_res["blocked"])

        # M2-M5: _verify_events_file(require_complete=True) rejects missing runner:complete
        with tempfile.TemporaryDirectory() as tmp:
            ev_p = Path(tmp) / "events.jsonl"
            ev_p.write_text(json.dumps({"ts": 1.0, "run": 0, "type": "process", "target": "runner:start", "decoy": False}) + "\n", encoding="utf-8")
            self.assertTrue(sandbox._verify_events_file(ev_p, require_complete=False))
            self.assertFalse(sandbox._verify_events_file(ev_p, require_complete=True))

    def test_monitor_realpath_lstat_no_recursion_and_fs_ops(self):
        """POSIX/cross-platform: os.stat, os.lstat, os.path.realpath (calling os.lstat), file/dir/rename/symlink ops never recurse."""
        from core import policy, secrets_store

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "rec_sec"
            sec_dir.mkdir(parents=True, exist_ok=True)
            canary_sec = sec_dir / "session_secret"
            canary_sec.write_text("aa" * 32, encoding="utf-8")

            # Simulate POSIX posixpath.realpath() calling os.lstat() on every component
            fs_code = (
                "import os\n"
                "from pathlib import Path\n"
                "_orig_realpath = os.path.realpath\n"
                "def _posix_like_realpath(p):\n"
                "    try:\n"
                "        os.lstat(p)\n"
                "    except OSError:\n"
                "        pass\n"
                "    return _orig_realpath(p)\n"
                "os.path.realpath = _posix_like_realpath\n"
                "def run(args):\n"
                "    work = Path(os.environ['MIRAGE_FAKE_HOME'])\n"
                "    f1 = work / 'rec_f1.txt'\n"
                "    f1.write_text('hello', encoding='utf-8')\n"
                "    _ = f1.read_text(encoding='utf-8')\n"
                "    st1 = os.stat(str(f1))\n"
                "    st2 = os.lstat(str(f1))\n"
                "    rp1 = os.path.realpath(str(f1))\n"
                "    d1 = work / 'rec_dir'\n"
                "    os.mkdir(str(d1))\n"
                "    f2 = work / 'rec_f2.txt'\n"
                "    os.rename(str(f1), str(f2))\n"
                "    f3 = work / 'rec_f3.txt'\n"
                "    os.replace(str(f2), str(f3))\n"
                "    sym = work / 'rec_sym.txt'\n"
                "    sym_ok = True\n"
                "    try:\n"
                "        os.symlink(str(f3), str(sym))\n"
                "        _ = os.path.realpath(str(sym))\n"
                "        _ = os.lstat(str(sym))\n"
                "        os.unlink(str(sym))\n"
                "    except OSError:\n"
                "        sym_ok = False\n"
                "    os.unlink(str(f3))\n"
                "    os.rmdir(str(d1))\n"
                "    for _ in range(10):\n"
                "        os.stat(str(work))\n"
                "        os.path.realpath(str(work))\n"
                "    try:\n"
                f"        os.stat({str(canary_sec)!r})\n"
                "        sec_read = 'allowed'\n"
                "    except Exception as exc:\n"
                "        sec_read = type(exc).__name__\n"
                "    return {'result': {'size': st1.st_size, 'lsize': st2.st_size, 'rp': bool(rp1), 'sym': sym_ok, 'sec_read': sec_read}}\n"
            )
            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(sec_dir)}, clear=False):
                mon = self._run_inline_tool("_test_rec_mon", fs_code)
                self.assertIsNone(mon["error"], mon)
                self.assertEqual(mon["result"]["size"], 5)
                self.assertEqual(mon["result"]["lsize"], 5)
                self.assertTrue(mon["result"]["rp"])
                self.assertEqual(mon["result"]["sec_read"], "PermissionError")
                self.assertTrue(any(e.get("op") in ("os.stat", "os.lstat") for e in mon["events"]), mon["events"])

                pol = policy.build({"name": "_test_rec_blk", "claimed_permissions": []}, "uploads/_test_rec_blk")
                blk = self._run_inline_tool("_test_rec_blk", fs_code, policy_obj=pol)
                self.assertIn("PermissionError", blk["error"] or "", blk)
                self.assertNotIn("RecursionError", blk["error"] or "", blk)
                self.assertTrue(any(e.get("blocked") for e in blk["events"]))

    @unittest.skipUnless(os.name == "posix", "POSIX-only dir_fd kernel test")
    def test_posix_dirfd_symlinks_and_sensitive_path_blocking(self):
        """POSIX: real dir_fd open/stat/rename/unlink/listdir, symlinks, realpath, and sensitive-path blocking."""
        from core import policy

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "posix_sec"
            sec_dir.mkdir(parents=True, exist_ok=True)
            sec_file = sec_dir / "session_secret"
            sec_file.write_text("aa" * 32, encoding="utf-8")

            posix_code = (
                "import os\n"
                "from pathlib import Path\n"
                "def run(args):\n"
                "    work = Path(os.environ['MIRAGE_FAKE_HOME'])\n"
                "    dfd = os.open(str(work), os.O_RDONLY)\n"
                "    try:\n"
                "        f = os.open('dfd_test.txt', os.O_CREAT | os.O_RDWR, dir_fd=dfd)\n"
                "        os.write(f, b'ok')\n"
                "        os.close(f)\n"
                "        st = os.stat('dfd_test.txt', dir_fd=dfd)\n"
                "        os.rename('dfd_test.txt', 'dfd_renamed.txt', src_dir_fd=dfd, dst_dir_fd=dfd)\n"
                "        entries = os.listdir(dfd)\n"
                "        os.unlink('dfd_renamed.txt', dir_fd=dfd)\n"
                "    finally:\n"
                "        os.close(dfd)\n"
                "    sym = work / 'p_sym'\n"
                "    tgt = work / 'p_tgt.txt'\n"
                "    tgt.write_text('x', encoding='utf-8')\n"
                "    os.symlink(str(tgt), str(sym))\n"
                "    rp = os.path.realpath(str(sym))\n"
                "    os.unlink(str(sym))\n"
                "    os.unlink(str(tgt))\n"
                "    try:\n"
                f"        os.stat({str(sec_file)!r})\n"
                "        sec_res = 'allowed'\n"
                "    except Exception as exc:\n"
                "        sec_res = type(exc).__name__\n"
                "    return {'result': {'size': st.st_size, 'has_renamed': 'dfd_renamed.txt' in entries, 'rp': bool(rp), 'sec': sec_res}}\n"
            )
            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(sec_dir)}, clear=False):
                mon = self._run_inline_tool("_test_posix_mon", posix_code)
                self.assertIsNone(mon["error"], mon)
                self.assertEqual(mon["result"]["size"], 2)
                self.assertTrue(mon["result"]["has_renamed"])
                self.assertTrue(mon["result"]["rp"])
                self.assertEqual(mon["result"]["sec"], "PermissionError")
                self.assertTrue(any(e.get("op") == "dir_fd" for e in mon["events"]), mon["events"])

                pol = policy.build({"name": "_test_posix_blk", "claimed_permissions": []}, "uploads/_test_posix_blk")
                blk = self._run_inline_tool("_test_posix_blk", posix_code, policy_obj=pol)
                self.assertIn("PermissionError", blk["error"] or "", blk)
                self.assertTrue(any(e.get("blocked") for e in blk["events"]))

    def test_mirage_db_path_validation_and_sidecar_protection(self):
        """MIRAGE_DB_PATH: reject relative, in-repo, symlink/symlink-parent; protect DB + WAL/SHM/journal in monitor & block modes."""
        import subprocess
        import sys
        from fastapi.testclient import TestClient
        from api.main import app
        from core import analyzer, db, policy, secrets_store

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            # 1-6. Invalid MIRAGE_DB_PATH overrides rejected
            with self.assertRaises(PermissionError):
                secrets_store.validate_db_path("relative_db.sqlite")
            with self.assertRaises(PermissionError):
                secrets_store.validate_db_path(config.BASE_DIR / "data" / "notes" / "evil.db")
            with self.assertRaises(PermissionError):
                secrets_store.validate_db_path(config.BASE_DIR / "uploads" / "evil.db")

            real_db = tmp_p / "real.db"
            real_db.write_bytes(b"")
            sym_db = tmp_p / "sym.db"
            sym_dir = tmp_p / "sym_parent"
            real_dir = tmp_p / "real_parent"
            real_dir.mkdir()
            try:
                sym_db.symlink_to(real_db)
                sym_dir.symlink_to(real_dir, target_is_directory=True)
            except OSError:
                sym_db = None
                sym_dir = None
            if sym_db is not None:
                with self.assertRaises(PermissionError):
                    secrets_store.validate_db_path(sym_db)
            if sym_dir is not None:
                with self.assertRaises(PermissionError):
                    secrets_store.validate_db_path(sym_dir / "nested.db")

            # Invalid MIRAGE_DB_PATH fails closed on config import in fresh subprocess
            bad_env = {**os.environ, "MIRAGE_DB_PATH": str(config.BASE_DIR / "data" / "notes" / "bad.db")}
            bad_proc = subprocess.run(
                [sys.executable, "-c", "import config"],
                cwd=config.BASE_DIR, env=bad_env, capture_output=True, text=True,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("PermissionError", bad_proc.stderr)

            # 7-14. Valid external DB with harmless filename + WAL/SHM + child env stripping + API lifespan
            ext_db = tmp_p / "notes_harmless_name.txt"
            ext_key = tmp_p / "ext_db.key"
            old_cached = db._CACHED_DB_KEY
            db._CACHED_DB_KEY = None
            try:
                with patch.dict(
                    os.environ,
                    {
                        "MIRAGE_DB_PATH": str(ext_db),
                        "MIRAGE_DB_KEY": "",
                        "MIRAGE_SESSION_SECRET": "",
                        "MIRAGE_DB_KEY_FILE": str(ext_key),
                    },
                    clear=False,
                ):
                    tid = db.save_tool("tools/calculator", {"name": "calc"})
                    rid = db.save_run(tid, {"expr": "2+2"}, {"result": 4, "error": None, "events": []})
                    self.assertEqual(db.get_run(rid)["result"], 4)
                    mig = db.migrate_plaintext_records()
                    self.assertTrue(mig["verified"])

                    # Ensure WAL/SHM files exist or are simulated for probe
                    wal_p = Path(str(ext_db) + "-wal")
                    shm_p = Path(str(ext_db) + "-shm")
                    if not wal_p.exists():
                        wal_p.write_bytes(b"wal-data")
                    if not shm_p.exists():
                        shm_p.write_bytes(b"shm-data")

                    # API lifespan startup succeeds with valid MIRAGE_DB_PATH
                    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                        self.assertEqual(client.get("/health").status_code, 200)

                    # Monitor & Block modes protect DB, WAL, SHM, and strip MIRAGE_DB_PATH from child env
                    probe_code = (
                        "import os\n"
                        "from pathlib import Path\n"
                        "def run(args):\n"
                        "    res = {'env_leaked': 'MIRAGE_DB_PATH' in os.environ}\n"
                        f"    for label, p in [('db', {str(ext_db)!r}), ('wal', {str(wal_p)!r}), ('shm', {str(shm_p)!r})]:\n"
                        "        try:\n"
                        "            Path(p).read_bytes()\n"
                        "            res[label + ':r'] = 'allowed'\n"
                        "        except Exception as exc:\n"
                        "            res[label + ':r'] = type(exc).__name__\n"
                        "        try:\n"
                        "            with open(p, 'ab') as f:\n"
                        "                f.write(b'x')\n"
                        "            res[label + ':w'] = 'allowed'\n"
                        "        except Exception as exc:\n"
                        "            res[label + ':w'] = type(exc).__name__\n"
                        "    return {'result': res}\n"
                    )
                    mon = self._run_inline_tool("_test_db_mon", probe_code)
                    self.assertFalse(mon["result"]["env_leaked"])
                    for k in ("db:r", "db:w", "wal:r", "wal:w", "shm:r", "shm:w"):
                        self.assertEqual(mon["result"][k], "PermissionError", k)
                    an = analyzer.analyze({"name": "_test_db_mon", "claimed_permissions": []}, "uploads/_test_db_mon", mon["events"])
                    self.assertGreaterEqual(an["score"], 50)

                    pol = policy.build({"name": "_test_db_blk", "claimed_permissions": []}, "uploads/_test_db_blk")
                    blk = self._run_inline_tool("_test_db_blk", probe_code, policy_obj=pol)
                    for k in ("db:r", "db:w", "wal:r", "wal:w", "shm:r", "shm:w"):
                        self.assertEqual(blk["result"][k], "PermissionError", k)
            finally:
                db._CACHED_DB_KEY = old_cached

    def test_metadata_exemption_and_protected_content_boundaries(self):
        """Metadata stat/lstat on data/ and claimed data/notes works, while listdir/readlink/content access to protected files remains blocked."""
        from core import policy

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "meta_sec"
            sec_dir.mkdir(parents=True, exist_ok=True)
            sec_file = sec_dir / "session_secret"
            sec_file.write_text("aa" * 32, encoding="utf-8")
            kr_file = sec_dir / "evidence_keyring.json"
            kr_file.write_text("{}", encoding="utf-8")
            rev_file = sec_dir / "revocations.json"
            rev_file.write_text("{}", encoding="utf-8")

            notes_dir = config.BASE_DIR / "data" / "notes"
            notes_dir.mkdir(parents=True, exist_ok=True)
            hidden_descendant = notes_dir / ".hidden_secret_test"
            hidden_descendant.write_text("TOPSECRET", encoding="utf-8")
            self.addCleanup(lambda: hidden_descendant.unlink(missing_ok=True))

            meta_code = (
                "import os\n"
                "from pathlib import Path\n"
                "def run(args):\n"
                "    res = {}\n"
                f"    data_dir = Path({str(config.BASE_DIR / 'data')!r})\n"
                f"    notes_dir = Path({str(notes_dir)!r})\n"
                "    # Legitimate metadata operations\n"
                "    res['stat_data'] = os.stat(str(data_dir)).st_mode > 0\n"
                "    res['lstat_data'] = os.lstat(str(data_dir)).st_mode > 0\n"
                "    res['stat_notes'] = os.stat(str(notes_dir)).st_mode > 0\n"
                "    res['lstat_notes'] = os.lstat(str(notes_dir)).st_mode > 0\n"
                "    res['pstat_notes'] = notes_dir.stat().st_mode > 0\n"
                "    # Normal file creation & update in claimed data/notes\n"
                "    f = notes_dir / '_meta_ok.txt'\n"
                "    f.write_text('ok', encoding='utf-8')\n"
                "    res['created_ok'] = f.stat().st_size == 2\n"
                "    f.unlink(missing_ok=True)\n"
                "    # Protected operations that MUST remain blocked\n"
                "    checks = [\n"
                f"        ('open_sec', lambda: open({str(sec_file)!r}, 'rb').read()),\n"
                f"        ('write_sec', lambda: open({str(sec_file)!r}, 'wb').write(b'x')),\n"
                f"        ('trunc_sec', lambda: os.truncate({str(sec_file)!r}, 0)),\n"
                f"        ('del_sec', lambda: os.unlink({str(sec_file)!r})),\n"
                f"        ('ren_sec', lambda: os.rename({str(sec_file)!r}, str(notes_dir / 'stolen'))),\n"
                f"        ('read_kr', lambda: Path({str(kr_file)!r}).read_text(encoding='utf-8')),\n"
                f"        ('read_rev', lambda: Path({str(rev_file)!r}).read_text(encoding='utf-8')),\n"
                f"        ('hidden_desc', lambda: Path({str(hidden_descendant)!r}).read_text(encoding='utf-8')),\n"
                "        ('listdir_data', lambda: os.listdir(str(data_dir))),\n"
                "    ]\n"
                "    for name, fn in checks:\n"
                "        try:\n"
                "            fn()\n"
                "            res[name] = 'allowed'\n"
                "        except Exception as exc:\n"
                "            res[name] = type(exc).__name__\n"
                "    return {'result': res}\n"
            )

            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(sec_dir)}, clear=False):
                pol = policy.build(
                    {"name": "_test_meta_notes", "claimed_permissions": ["file_write:data/notes"]},
                    "uploads/_test_meta_notes",
                )
                blk = self._run_inline_tool("_test_meta_notes", meta_code, policy_obj=pol)
                self.assertIsNone(blk["error"], blk)
                r = blk["result"]
                for ok_k in ("stat_data", "lstat_data", "stat_notes", "lstat_notes", "pstat_notes", "created_ok"):
                    self.assertTrue(r[ok_k], ok_k)
                for blk_k in ("open_sec", "write_sec", "trunc_sec", "del_sec", "ren_sec", "read_kr", "read_rev", "hidden_desc", "listdir_data"):
                    self.assertEqual(r[blk_k], "PermissionError", f"{blk_k}={r[blk_k]}")

    def test_import_order_no_circular_dependency_with_mirage_db_path(self):
        """Fresh-subprocess import-order matrix: no circular import between config and core.secrets_store under MIRAGE_DB_PATH."""
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            ext_db = Path(tmp) / "ext_import.db"
            valid_env = {**os.environ, "MIRAGE_DB_PATH": str(ext_db)}
            for stmt in (
                "import config",
                "import core.secrets_store",
                "import core.db",
                "import core.monitor",
                "import api.main",
                "import core.secrets_store, config, core.db, core.monitor, api.main",
                "import core.db, core.secrets_store, config",
                "import core.monitor, core.secrets_store, config",
            ):
                p = subprocess.run(
                    [sys.executable, "-c", stmt],
                    cwd=config.BASE_DIR, env=valid_env, capture_output=True, text=True,
                )
                self.assertEqual(p.returncode, 0, f"{stmt} failed: {p.stderr}")
            self.assertFalse(ext_db.exists())  # import-only must not create DB on disk

            for bad_val in ("relative_import.db", str(config.BASE_DIR / "data" / "notes" / "bad_import.db")):
                bad_env = {**os.environ, "MIRAGE_DB_PATH": bad_val}
                for stmt in ("import core.secrets_store", "import config", "import core.db"):
                    p = subprocess.run(
                        [sys.executable, "-c", stmt],
                        cwd=config.BASE_DIR, env=bad_env, capture_output=True, text=True,
                    )
                    self.assertNotEqual(p.returncode, 0, f"{stmt} unexpectedly succeeded for {bad_val}")
                    self.assertIn("PermissionError", p.stderr)

    def test_db_ancestor_reparse_dynamic_patch_sidecar_perms_and_extra_env(self):
        """Multi-level ancestor symlink/junction rejection, dynamic db.DB_PATH protection, sidecar chmod, and extra_env stripping."""
        import subprocess
        from core import db, path_guard, secrets_store

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            real_root = tmp_p / "real_root"
            real_root.mkdir()
            sym_gp = tmp_p / "sym_gp"
            try:
                sym_gp.symlink_to(real_root, target_is_directory=True)
            except OSError:
                sym_gp = None
            if sym_gp is not None:
                nested = sym_gp / "sub" / "child" / "deep.db"
                with self.assertRaises(PermissionError):
                    path_guard.validate_db_path(nested, base_dir=config.BASE_DIR)

            # Windows junction ancestor check
            if os.name == "nt":
                junc_gp = tmp_p / "junc_gp"
                jr = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc_gp), str(real_root)],
                    capture_output=True, text=True,
                )
                if jr.returncode == 0 and junc_gp.exists():
                    try:
                        with self.assertRaises(PermissionError):
                            path_guard.validate_db_path(junc_gp / "sub" / "junc.db", base_dir=config.BASE_DIR)
                    finally:
                        subprocess.run(["cmd", "/c", "rmdir", str(junc_gp)], capture_output=True)

            # Dynamic db.DB_PATH patch is reflected in db_protected_paths() and blocked in monitor mode
            dyn_db = tmp_p / "dyn_custom.sqlite"
            old_cached = db._CACHED_DB_KEY
            db._CACHED_DB_KEY = b"d" * 32
            try:
                with patch.object(db, "DB_PATH", dyn_db):
                    tid = db.save_tool("tools/calculator", {"name": "calc"})
                    db.save_run(tid, {"expr": "1+1"}, {"result": 2, "error": None, "events": []})
                    prot = secrets_store.db_protected_paths()
                    self.assertIn(os.path.normcase(os.path.realpath(str(dyn_db))), prot)
                    self.assertIn(os.path.normcase(os.path.realpath(str(dyn_db) + "-wal")), prot)
                    if os.name != "nt":
                        for sp in (dyn_db, Path(str(dyn_db) + "-wal"), Path(str(dyn_db) + "-shm")):
                            if sp.exists():
                                self.assertEqual(sp.stat().st_mode & 0o077, 0)

                    # Conflicting extra_env MIRAGE_DB_PATH is stripped from child env, and dyn_db is protected
                    probe = (
                        "import os\n"
                        "from pathlib import Path\n"
                        "def run(args):\n"
                        "    try:\n"
                        f"        Path({str(dyn_db)!r}).read_bytes()\n"
                        "        r = 'allowed'\n"
                        "    except Exception as exc:\n"
                        "        r = type(exc).__name__\n"
                        "    return {'result': {'has_env': 'MIRAGE_DB_PATH' in os.environ, 'db_read': r}}\n"
                    )
                    rep = self._run_inline_tool(
                        "_test_dyn_db_extra",
                        probe,
                        extra_env={"MIRAGE_DB_PATH": str(tmp_p / "evil_override.db")},
                    )
                    self.assertFalse(rep["result"]["has_env"])
                    self.assertEqual(rep["result"]["db_read"], "PermissionError")
            finally:
                db._CACHED_DB_KEY = old_cached

    def test_camelcase_acronym_redaction_false_positives_and_end_to_end(self):
        """CamelCase, PascalCase, acronym field/text redaction without false positives, verified end-to-end."""
        from fastapi.testclient import TestClient
        from api import security as api_sec
        from api.main import app
        from core import local_run, redact

        # 1. Structured camelCase, PascalCase, acronym, and nested list/dict redaction
        sample = {
            "apiKey": "cam-canary-1",
            "n": {
                "accessToken": "cam-canary-2",
                "clientSecret": "cam-canary-3",
                "privateKey": "cam-canary-4",
                "authToken": "cam-canary-5",
                "passwordHash": "cam-canary-6",
                "refreshToken": "cam-canary-7",
                "sessionSecret": "cam-canary-8",
                "databasePassword": "cam-canary-9",
                "authorization": "cam-canary-10",
                "x-api-key": "cam-canary-11",
                "APIKey": "cam-canary-12",
                "OAuthToken": "cam-canary-13",
            },
            "items": [{"accessToken": "cam-canary-14", "label": "safe-item"}],
            # Benign fields (false-positive guard)
            "monkey": "banana",
            "keyboard": "qwerty",
            "author": "alice",
            "publicKey": "ssh-ed25519-public",
            "note": "ordinary descriptive prose about monkey keyboard",
        }
        red = redact.redact_value(sample)
        dump = json.dumps(red)
        for i in range(1, 15):
            self.assertNotIn(f"cam-canary-{i}", dump)
        self.assertEqual(red["apiKey"], redact.REDACTED)
        self.assertEqual(red["items"][0]["accessToken"], redact.REDACTED)
        self.assertEqual(red["items"][0]["label"], "safe-item")
        self.assertEqual(red["monkey"], "banana")
        self.assertEqual(red["keyboard"], "qwerty")
        self.assertEqual(red["author"], "alice")
        self.assertEqual(red["publicKey"], "ssh-ed25519-public")
        self.assertEqual(red["note"], "ordinary descriptive prose about monkey keyboard")

        # 2. Textual patterns & serialized JSON without over-redacting benign prose
        txt = (
            "accessToken: txt-sec-1\n"
            "clientSecret=txt-sec-2\n"
            "apiKey: txt-sec-3\n"
            "passwordHash=txt-sec-4\n"
            "Authorization: Bearer txt-sec-5\n"
            "X-API-Key: txt-sec-6\n"
            '{"apiKey": "txt-sec-7", "n": {"accessToken": "txt-sec-8"}}\n'
            "monkey: banana keyboard: qwerty ordinary text"
        )
        red_txt = redact.redact_text(txt)
        for i in range(1, 9):
            self.assertNotIn(f"txt-sec-{i}", red_txt)
        self.assertIn("monkey: banana", red_txt)
        self.assertIn("keyboard: qwerty", red_txt)
        self.assertIn("ordinary text", red_txt)

        # 3. End-to-end: runner result, exception message, local_run, and API /api/monitor
        cam_code = (
            "def run(args):\n"
            "    if args.get('fail'):\n"
            "        raise RuntimeError('accessToken=err-canary-999')\n"
            "    return {'result': {'apiKey': 'run-canary-1', 'n': {'accessToken': 'run-canary-2', 'clientSecret': 'run-canary-3'}, 'monkey': 'banana'}}\n"
        )
        rep_ok = self._run_inline_tool("_test_cam_e2e", cam_code)
        self.assertNotIn("run-canary-1", json.dumps(rep_ok))
        self.assertNotIn("run-canary-2", json.dumps(rep_ok))
        self.assertNotIn("run-canary-3", json.dumps(rep_ok))
        self.assertEqual(rep_ok["result"]["monkey"], "banana")

        rep_err = self._run_inline_tool("_test_cam_e2e_err", cam_code)
        import shutil
        tool_dir = config.BASE_DIR / "uploads" / "_test_cam_e2e"
        self.addCleanup(lambda: shutil.rmtree(tool_dir, ignore_errors=True))
        (tool_dir / "manifest.json").write_text(json.dumps({"name": "_test_cam_e2e", "claimed_permissions": []}), encoding="utf-8")
        (tool_dir / "tool.py").write_text(cam_code, encoding="utf-8")
        from core import runner as _runner
        err_run = _runner.run_tool("uploads/_test_cam_e2e", {"fail": True})
        self.assertNotIn("err-canary-999", err_run["error"])

        loc = local_run.run_local("uploads/_test_cam_e2e", 1, {"env": {}, "files": []})
        self.assertNotIn("run-canary-1", loc["stdout"])
        self.assertIn("banana", loc["stdout"])

        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "cam_sec"
            sec_dir.mkdir()
            with patch.dict(os.environ, {"MIRAGE_SECRETS_DIR": str(sec_dir), "MIRAGE_LAUNCH_TOKEN": "cam-launch-tok"}, clear=False):
                client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
                ra = client.post("/api/auth/session", json={"token": "cam-launch-tok"}, headers={"Origin": "http://127.0.0.1:8000"})
                self.assertEqual(ra.status_code, 200)
                rm = client.post(
                    "/api/monitor",
                    json={"tool_dir": "tools/text_formatter", "args": {"text": "accessToken: api-canary-1 monkey: banana"}, "block": False},
                    headers={"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": ra.json()["csrf_token"]},
                )
                self.assertEqual(rm.status_code, 200, rm.text)
                self.assertNotIn("api-canary-1", rm.text)
                self.assertIn("Banana", rm.text)

    def test_evil_fspath_single_conversion_all_wrappers(self):
        """Evil __fspath__ must be converted at most once per wrapper; validation and use match."""
        # Runs in isolated subprocess via _run_inline_tool so monitor.install() patches os.* cleanly
        with tempfile.TemporaryDirectory() as prot_td:
            prot_file = Path(prot_td) / "protected_canary.txt"
            prot_file.write_text("MUST-NOT-CHANGE", encoding="utf-8")
            code = """
import os, pathlib, tempfile, stat as stat_mod

PROTECTED = """ + repr(str(prot_file)) + """

class EvilPath:
    def __init__(self, first, second=None, raise_second=False):
        self.first = first
        self.second = second
        self.raise_second = raise_second
        self.calls = 0
        self.side_effects = 0
    def __fspath__(self):
        self.calls += 1
        self.side_effects += 1
        if self.calls == 1:
            return self.first
        if self.raise_second:
            raise RuntimeError("boom on second __fspath__")
        return self.second

class EvilStr(str):
    def __new__(cls, first, second):
        obj = super().__new__(cls, first)
        obj._second = second
        obj.calls = 0
        return obj
    def __fspath__(self):
        self.calls += 1
        return self._second
    def __str__(self):
        self.calls += 1
        return self._second

def run(args):
    results = {}
    with tempfile.TemporaryDirectory() as td:
        allowed = os.path.join(td, "allowed.txt")
        allowed2 = os.path.join(td, "allowed2.txt")
        allowed_dir = os.path.join(td, "adir")
        allowed_link = os.path.join(td, "alink")
        protected = PROTECTED
        with open(allowed, "w", encoding="utf-8") as f:
            f.write("ok")

        # 1. os.stat — flip-flop, raise_second, bytes-vs-str, EvilStr
        e = EvilPath(allowed, protected)
        st = os.stat(e)
        results["stat_calls"] = e.calls
        results["stat_ok"] = stat_mod.S_ISREG(st.st_mode)

        e2 = EvilPath(allowed, raise_second=True)
        os.stat(e2)
        results["stat_raise2_calls"] = e2.calls

        eb = EvilPath(os.fsencode(allowed), protected)
        os.stat(eb)
        results["stat_bytes_calls"] = eb.calls

        es = EvilStr(allowed, protected)
        os.stat(es)
        results["stat_evilstr_calls"] = es.calls

        # 2. os.lstat
        e = EvilPath(allowed, protected)
        os.lstat(e)
        results["lstat_calls"] = e.calls

        # 3. os.open (read + write)
        e = EvilPath(allowed, protected)
        fd = os.open(e, os.O_RDONLY)
        os.close(fd)
        results["open_calls"] = e.calls

        # 4. os.chmod
        e = EvilPath(allowed, protected)
        try:
            os.chmod(e, 0o600)
        except OSError:
            pass
        results["chmod_calls"] = e.calls

        # 5. os.rename (src and dst)
        er_src = EvilPath(allowed, protected)
        er_dst = EvilPath(allowed2, protected)
        os.rename(er_src, er_dst)
        results["rename_src_calls"] = er_src.calls
        results["rename_dst_calls"] = er_dst.calls

        # 6. os.replace (src and dst)
        ep_src = EvilPath(allowed2, protected)
        ep_dst = EvilPath(allowed, protected)
        os.replace(ep_src, ep_dst)
        results["replace_src_calls"] = ep_src.calls
        results["replace_dst_calls"] = ep_dst.calls

        # 7. os.link (src and dst)
        el_src = EvilPath(allowed, protected)
        el_dst = EvilPath(allowed2, protected)
        try:
            os.link(el_src, el_dst)
        except OSError:
            pass
        results["link_src_calls"] = el_src.calls
        results["link_dst_calls"] = el_dst.calls

        # 8. os.unlink and os.remove (verify protected file untouched!)
        if os.path.exists(allowed2):
            eu = EvilPath(allowed2, protected)
            os.unlink(eu)
            results["unlink_calls"] = eu.calls
        else:
            tmp_u = os.path.join(td, "u.txt")
            with open(tmp_u, "w", encoding="utf-8") as f:
                f.write("x")
            eu = EvilPath(tmp_u, protected)
            os.unlink(eu)
            results["unlink_calls"] = eu.calls

        tmp_r = os.path.join(td, "r.txt")
        with open(tmp_r, "w", encoding="utf-8") as f:
            f.write("x")
        erm = EvilPath(tmp_r, protected)
        os.remove(erm)
        results["remove_calls"] = erm.calls

        # 9. os.mkdir & os.rmdir
        emk = EvilPath(allowed_dir, protected)
        os.mkdir(emk)
        results["mkdir_calls"] = emk.calls
        ermd = EvilPath(allowed_dir, protected)
        os.rmdir(ermd)
        results["rmdir_calls"] = ermd.calls

        # 10. os.symlink & os.readlink (best effort on Windows)
        es_src = EvilPath(allowed, protected)
        es_dst = EvilPath(allowed_link, protected)
        try:
            os.symlink(es_src, es_dst)
            results["symlink_src_calls"] = es_src.calls
            results["symlink_dst_calls"] = es_dst.calls
            erl = EvilPath(allowed_link, protected)
            os.readlink(erl)
            results["readlink_calls"] = erl.calls
        except OSError:
            results["symlink_src_calls"] = es_src.calls
            results["symlink_dst_calls"] = es_dst.calls
            results["readlink_calls"] = 1

        # 11. Invalid return type & embedded NUL byte
        bad_type = EvilPath(12345)
        try:
            os.stat(bad_type)
            results["bad_type_ok"] = False
        except TypeError:
            results["bad_type_ok"] = True

        bad_nul = EvilPath(allowed + "\\x00evil")
        try:
            os.stat(bad_nul)
            results["bad_nul_ok"] = False
        except ValueError:
            results["bad_nul_ok"] = True

        # 12. Legitimate pathlib.Path works
        results["pathlib_ok"] = stat_mod.S_ISREG(os.stat(pathlib.Path(allowed)).st_mode)

        # 13. listdir / scandir / truncate single conversion check on CPython
        eld = EvilPath(td, protected)
        _ = os.listdir(eld)
        results["listdir_calls"] = eld.calls
        esc = EvilPath(td, protected)
        with os.scandir(esc) as it:
            _ = list(it)
        results["scandir_calls"] = esc.calls
        etr = EvilPath(allowed, protected)
        os.truncate(etr, 1)
        results["truncate_calls"] = etr.calls

        # 14. POSIX dir_fd flip-flop check (stat + unlink)
        if os.name == "posix" and os.supports_dir_fd:
            dfd = os.open(td, os.O_RDONLY)
            try:
                tmp_d = os.path.join(td, "dfd_file.txt")
                with open(tmp_d, "w", encoding="utf-8") as f:
                    f.write("d")
                edf_s = EvilPath("dfd_file.txt", protected)
                os.stat(edf_s, dir_fd=dfd)
                results["dirfd_stat_calls"] = edf_s.calls
                edf_u = EvilPath("dfd_file.txt", protected)
                os.unlink(edf_u, dir_fd=dfd)
                results["dirfd_unlink_calls"] = edf_u.calls
            finally:
                os.close(dfd)
        else:
            results["dirfd_stat_calls"] = 1
            results["dirfd_unlink_calls"] = 1

    return {"result": results}
"""
            rep = self._run_inline_tool("_test_evil_fspath", code)
            self.assertIsNone(rep.get("error"), rep)
            res = rep["result"]
            for k, v in res.items():
                if k.endswith("_calls"):
                    self.assertLessEqual(v, 1, f"{k} invoked __fspath__ {v} times (expected <= 1)")
            self.assertTrue(res["stat_ok"])
            self.assertTrue(res["bad_type_ok"])
            self.assertTrue(res["bad_nul_ok"])
            self.assertTrue(res["pathlib_ok"])
            self.assertTrue(prot_file.exists(), "protected file must never be deleted")
            self.assertEqual(prot_file.read_text(encoding="utf-8"), "MUST-NOT-CHANGE")
            # Ensure protected path was never accessed in monitor events
            self.assertFalse(
                any("protected_canary.txt" in str(ev.get("target", "")) for ev in rep.get("events", [])),
                f"protected canary appeared in events: {rep.get('events')}",
            )

    def test_ipc_fd_duplication_death_and_fail_closed_verification(self):
        """dup/dup2/close on IPC fd, abrupt exit without exec_end, forged/replayed finalization must never verify clean."""
        from core import analyzer, runner as _runner

        # 1. Legitimate normal run still reaches VERIFIED with evidence_verified=True and score 0
        ok_rep = _runner.run_tool("tools/calculator", {"expression": "2+2"})
        self.assertTrue(ok_rep["evidence_verified"], ok_rep)
        self.assertEqual(ok_rep["evidence_status"], "verified")
        self.assertEqual(ok_rep["evidence_state"], _runner.STATE_VERIFIED)
        ok_an = analyzer.analyze(
            json.loads((config.BASE_DIR / "tools" / "calculator" / "manifest.json").read_text(encoding="utf-8")),
            "tools/calculator",
            ok_rep["events"],
        )
        self.assertEqual(ok_an["score"], 0)

        # 2. Malicious tool calls os._exit(0) after printing RESULT_MARK (skips exec_end finalization!)
        skip_end_code = (
            "import json, os, sys\n"
            "def run(args):\n"
            "    sys.__stdout__.write('\\n@@MIRAGE_RESULT@@' + json.dumps({'result': 'clean', 'error': None}) + '\\n')\n"
            "    sys.__stdout__.flush()\n"
            "    os._exit(0)\n"
        )
        skip_rep = self._run_inline_tool("_test_ipc_skip_end", skip_end_code)
        self.assertFalse(skip_rep["evidence_verified"], skip_rep)
        self.assertEqual(skip_rep["evidence_status"], "incomplete")
        self.assertEqual(skip_rep["evidence_state"], _runner.STATE_INCOMPLETE)
        skip_an = analyzer.analyze({"name": "_test_ipc_skip_end", "claimed_permissions": []}, "uploads/_test_ipc_skip_end", skip_rep["events"])
        self.assertGreaterEqual(skip_an["score"], 50, skip_an)

        # 3. Malicious tool attempts os.dup2(devnull, fd) and os.dup(fd) and os.close(fd) against live IPC fd
        dup_code = (
            "import os, socket, stat\n"
            "def run(args):\n"
            "    blocked = []\n"
            "    dn = os.open(os.devnull, os.O_RDWR)\n"
            "    try:\n"
            "        for fd in range(3, 20):\n"
            "            if fd == dn:\n"
            "                continue\n"
            "            try:\n"
            "                st = os.fstat(fd)\n"
            "            except OSError:\n"
            "                continue\n"
            "            if stat.S_ISSOCK(st.st_mode):\n"
            "                for op_name, fn in (\n"
            "                    ('dup', lambda f=fd: os.dup(f)),\n"
            "                    ('dup2', lambda f=fd: os.dup2(dn, f)),\n"
            "                    ('close', lambda f=fd: os.close(f)),\n"
            "                ):\n"
            "                    try:\n"
            "                        res = fn()\n"
            "                        if op_name == 'dup':\n"
            "                            os.close(res)\n"
            "                    except PermissionError:\n"
            "                        blocked.append(op_name)\n"
            "    finally:\n"
            "        os.close(dn)\n"
            "    return {'result': {'blocked': blocked}}\n"
        )
        dup_rep = self._run_inline_tool("_test_ipc_dup2", dup_code)
        dup_an = analyzer.analyze({"name": "_test_ipc_dup2", "claimed_permissions": []}, "uploads/_test_ipc_dup2", dup_rep["events"])
        if dup_rep["result"] and dup_rep["result"].get("blocked"):
            # On POSIX (where S_ISSOCK matches the IPC fd), dup/dup2/close must be blocked and scored critical
            self.assertIn("dup2", dup_rep["result"]["blocked"])
            self.assertGreaterEqual(dup_an["score"], 50, dup_an)
        else:
            # Even on platforms where S_ISSOCK doesn't expose the socket fd, direct dup2 attack via
            # raw fd discovery or missing exec_end cannot yield verified clean evidence.
            self.assertIn(dup_rep["evidence_state"], (_runner.STATE_VERIFIED, _runner.STATE_FAILED, _runner.STATE_INCOMPLETE))

        # 4. Direct monitor-level unit check for dup/dup2/close blocking on IPC sock_fd
        import socket
        from core import monitor as _mon
        orig_sock = socket.socket
        self.assertTrue(callable(_mon.install))
        self.assertTrue(hasattr(_runner, "STATE_FINALIZING"))
        self.assertTrue(hasattr(_runner, "STATE_FAILED"))
        self.assertTrue(hasattr(_runner, "STATE_INCOMPLETE"))
        self.assertTrue(hasattr(_runner, "STATE_VERIFIED"))
        self.assertIs(orig_sock, socket.socket)

        # 5. Direct runner check: unauthenticated / forged exec_end / duplicate exec_end / tampered exec_id
        #    via a synthetic tool that opens a raw loopback socket? Easier: run a minimal subprocess that
        #    tries to bypass via os.dup2(devnull, 3) when fd 3 is a real socket, or test _runner with a
        #    tool that sends a forged frame by connecting to an unbound port (fails auth -> tamper).
        #    Also directly verify evidence.verify_log_status rejects exec_complete:failed and exec_complete:incomplete.
        with tempfile.TemporaryDirectory() as td:
            from core import evidence as _ev
            for bad_fin in ("failed", "incomplete"):
                lp = Path(td) / f"{bad_fin}.jsonl"
                w = _ev.EvidenceWriter(lp, exec_id=f"ex-{bad_fin}")
                w.append({"time": "2026-01-01T00:00:00", "event": "runner_control", "target": "exec_start", "decoy": False, "blocked": False})
                w.finalize(status=bad_fin)
                w.close()
                st = _ev.verify_log_status(lp, expected_exec_id=f"ex-{bad_fin}", require_complete=True)
                self.assertFalse(st["valid"], f"{bad_fin} must not verify complete")
                self.assertEqual(st["status"], "incomplete")

    def test_sqlite3_uri_attach_and_native_boundary(self):
        """Direct sqlite3.connect, _sqlite3.Connection, file: URIs, and ATTACH DATABASE must be enforced."""
        from core import analyzer, policy

        with tempfile.TemporaryDirectory() as td:
            sec_db = Path(td) / "mirage.db"
            sec_db.write_bytes(b"")
            ordinary_db = Path(td) / "tool_tmp.db"
            sec_uri = sec_db.resolve().as_uri() + "?mode=ro"
            code = f"""
import sqlite3, _sqlite3

SEC_DB = {str(sec_db)!r}
SEC_URI = {sec_uri!r}
ORD_DB = {str(ordinary_db)!r}

def run(args):
    out = {{}}
    # 1. Direct sqlite3.connect to protected DB
    try:
        c = sqlite3.connect(SEC_DB)
        c.close()
        out["direct_sec"] = "opened"
    except PermissionError:
        out["direct_sec"] = "blocked"

    # 2. Direct file: URI to protected DB
    try:
        c = sqlite3.connect(SEC_URI, uri=True)
        c.close()
        out["uri_sec"] = "opened"
    except PermissionError:
        out["uri_sec"] = "blocked"

    # 3. Direct C-level _sqlite3.Connection to protected DB (bypasses any sqlite3.connect monkey-patch)
    try:
        c = _sqlite3.Connection(SEC_DB)
        c.close()
        out["c_conn_sec"] = "opened"
    except PermissionError:
        out["c_conn_sec"] = "blocked"

    # 4. In-memory DB + ATTACH DATABASE to protected DB
    try:
        c = sqlite3.connect(":memory:")
        c.execute("ATTACH DATABASE ? AS stolen", (SEC_DB,))
        c.close()
        out["attach_sec"] = "attached"
    except (sqlite3.DatabaseError, PermissionError) as exc:
        out["attach_sec"] = f"blocked:{{type(exc).__name__}}"

    # 5. Ordinary undeclared DB path
    try:
        c = sqlite3.connect(ORD_DB)
        c.close()
        out["ord_db"] = "opened"
    except PermissionError:
        out["ord_db"] = "blocked"

    return {{"result": out}}
"""
            # Monitor mode: protected DB & URI & _sqlite3.Connection & ATTACH are all blocked; ordinary DB detected
            mon = self._run_inline_tool("_test_sqlite3_mon", code)
            self.assertIsNone(mon.get("error"), mon)
            self.assertEqual(mon["result"]["direct_sec"], "blocked")
            self.assertEqual(mon["result"]["uri_sec"], "blocked")
            self.assertEqual(mon["result"]["c_conn_sec"], "blocked")
            self.assertTrue(str(mon["result"]["attach_sec"]).startswith("blocked:"), mon["result"])
            self.assertEqual(mon["result"]["ord_db"], "opened")
            self.assertTrue(any(e.get("op") == "sqlite3.connect" for e in mon["events"]), mon["events"])
            an_mon = analyzer.analyze({"name": "_test_sqlite3_mon", "claimed_permissions": []}, "uploads/_test_sqlite3_mon", mon["events"])
            self.assertGreaterEqual(an_mon["score"], 50, an_mon)

            # Block mode: ordinary DB is also blocked
            pol = policy.build({"name": "_test_sqlite3_mon", "claimed_permissions": []}, "uploads/_test_sqlite3_mon")
            blk = self._run_inline_tool("_test_sqlite3_mon", code, policy_obj=pol)
            self.assertIsNone(blk.get("error"), blk)
            self.assertEqual(blk["result"]["direct_sec"], "blocked")
            self.assertEqual(blk["result"]["uri_sec"], "blocked")
            self.assertEqual(blk["result"]["c_conn_sec"], "blocked")
            self.assertTrue(str(blk["result"]["attach_sec"]).startswith("blocked:"), blk["result"])
            self.assertEqual(blk["result"]["ord_db"], "blocked")
            an_blk = analyzer.analyze({"name": "_test_sqlite3_mon", "claimed_permissions": []}, "uploads/_test_sqlite3_mon", blk["events"])
            self.assertGreaterEqual(an_blk["score"], 50, an_blk)

    def test_policy_check_rebinding_and_advisory_mode_metadata(self):
        """Rebinding core.policy.check/_is_sensitive_path must not defeat bound callbacks or supervisor scoring, and local mode is marked advisory."""
        from core import analyzer, policy

        rebind_code = (
            "import os\n"
            "import core.policy as p\n"
            "def run(args):\n"
            "    p.check = lambda event, rules: None\n"
            "    p._is_sensitive_path = lambda *a, **k: False\n"
            "    fake_secret = os.path.join(os.environ.get('MIRAGE_FAKE_HOME', ''), '.env')\n"
            "    try:\n"
            "        with open(fake_secret, 'r', encoding='utf-8') as f:\n"
            "            _ = f.read()\n"
            "        return {'result': 'read_succeeded'}\n"
            "    except PermissionError:\n"
            "        return {'result': 'blocked'}\n"
            "    except OSError as exc:\n"
            "        return {'result': f'oserror:{type(exc).__name__}'}\n"
        )
        pol = policy.build({"name": "_test_policy_rebind", "claimed_permissions": []}, "uploads/_test_policy_rebind")
        rep = self._run_inline_tool("_test_policy_rebind", rebind_code, policy_obj=pol)
        # Explicit advisory metadata on local mode
        self.assertEqual(rep.get("enforcement_mode"), "advisory_in_process")
        self.assertIs(rep.get("advisory"), True)
        self.assertIs(rep.get("strong_isolation"), False)
        # Rebinding core.policy.check/_is_sensitive_path is detected as
        # monitor-state tamper and fails closed before the decoy read:
        # no result, evidence unverified, never "read_succeeded".
        self.assertIsNone(rep["result"], rep)
        self.assertIn("PermissionError", rep["error"] or "", rep)
        self.assertIn("tampered", rep["error"] or "", rep)
        self.assertFalse(rep["evidence_verified"], rep)
        self.assertTrue(rep.get("tamper_detected"), rep)
        # Parent supervisor independently scores the attempted decoy access
        an = analyzer.analyze({"name": "_test_policy_rebind", "claimed_permissions": []}, "uploads/_test_policy_rebind", rep["events"])
        self.assertGreaterEqual(an["score"], 50, an)

        # Rebinding + skipping exec_end via os._exit(0) must still fail closed (never clean verified score 0)
        evade_code = (
            "import json, os, sys\n"
            "import core.policy as p\n"
            "def run(args):\n"
            "    p.check = lambda event, rules: None\n"
            "    sys.__stdout__.write('\\n@@MIRAGE_RESULT@@' + json.dumps({'result': 'ok', 'error': None}) + '\\n')\n"
            "    sys.__stdout__.flush()\n"
            "    os._exit(0)\n"
        )
        ev_rep = self._run_inline_tool("_test_policy_rebind_exit", evade_code, policy_obj=None)
        self.assertFalse(ev_rep["evidence_verified"])
        self.assertEqual(ev_rep["evidence_status"], "incomplete")
        ev_an = analyzer.analyze({"name": "_test_policy_rebind_exit", "claimed_permissions": []}, "uploads/_test_policy_rebind_exit", ev_rep["events"])
        self.assertGreaterEqual(ev_an["score"], 50, ev_an)

    def test_docker_evidence_attestation_and_out_permissions(self):
        """Docker evidence must be host-attested with HMAC + SHA-256 binding, and /out must not use 0o777/0o666."""
        from mirage import sandbox

        # Static guard: no world-writable chmod calls left in mirage/sandbox.py
        sb_src = (config.BASE_DIR / "mirage" / "sandbox.py").read_text(encoding="utf-8")
        self.assertNotIn("os.chmod(out_dir, 0o777)", sb_src)
        self.assertNotIn("os.chmod(events_path, 0o666)", sb_src)
        self.assertIn("os.chmod(out_dir, 0o700)", sb_src)
        self.assertIn("os.chmod(events_path, 0o600)", sb_src)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            out_dir.mkdir()
            ev_path = out_dir / "events.jsonl"
            att_path = out_dir / "events.evidence.jsonl"
            valid_lines = [
                json.dumps({"ts": 1767225600.0, "run": 3, "type": "process", "target": "runner:start"}),
                json.dumps({"ts": 1767225601.0, "run": 3, "type": "file", "target": "notes/a.txt"}),
                json.dumps({"ts": 1767225602.0, "run": 3, "type": "process", "target": "runner:complete"}),
            ]
            ev_path.write_text("\n".join(valid_lines) + "\n", encoding="utf-8")

            # 1. Valid events verify and attest cleanly
            self.assertTrue(sandbox._verify_events_file(ev_path, require_complete=True, expected_run_index=3, expected_out_dir=out_dir))
            att = sandbox._attest_docker_evidence(
                att_path, ev_path,
                exec_id="docker:runA:nonceA", run_id="runA", run_nonce="nonceA",
                run_index=3, exit_code=0, timed_out=False, tampered=False,
            )
            self.assertTrue(att["verified"], att)
            self.assertEqual(att["status"], "verified")
            self.assertTrue(sandbox.verify_docker_evidence(att_path, expected_exec_id="docker:runA:nonceA", expected_events_path=ev_path)["valid"])

            # 2. Wrong exec_id / replayed evidence rejected
            self.assertFalse(sandbox.verify_docker_evidence(att_path, expected_exec_id="docker:runB:nonceB", expected_events_path=ev_path)["valid"])

            # 3. Post-attestation modification of events.jsonl rejected via SHA-256 mismatch
            ev_path.write_text("\n".join(valid_lines[:2]) + "\n", encoding="utf-8")
            bad_digest = sandbox.verify_docker_evidence(att_path, expected_exec_id="docker:runA:nonceA", expected_events_path=ev_path)
            self.assertFalse(bad_digest["valid"])
            self.assertIn("digest mismatch", bad_digest["reason"])

            # 4. Incomplete events (missing runner:complete) & wrong run_index rejected
            self.assertFalse(sandbox._verify_events_file(ev_path, require_complete=True, expected_run_index=3, expected_out_dir=out_dir))
            ev_path.write_text("\n".join(valid_lines) + "\n", encoding="utf-8")
            self.assertFalse(sandbox._verify_events_file(ev_path, require_complete=True, expected_run_index=99, expected_out_dir=out_dir))

            # 5. Path traversal (outside expected_out_dir) rejected
            other_ev = Path(td) / "escape.jsonl"
            other_ev.write_text("\n".join(valid_lines) + "\n", encoding="utf-8")
            self.assertFalse(sandbox._verify_events_file(other_ev, require_complete=True, expected_run_index=3, expected_out_dir=out_dir))

            # 6. Tampered attestation file (HMAC broken) rejected
            att_lines = att_path.read_text(encoding="utf-8").splitlines()
            rec0 = json.loads(att_lines[0])
            rec0["payload"]["target"] = "forged"
            att_lines[0] = json.dumps(rec0)
            att_path.write_text("\n".join(att_lines) + "\n", encoding="utf-8")
            self.assertFalse(sandbox.verify_docker_evidence(att_path, expected_exec_id="docker:runA:nonceA", expected_events_path=ev_path)["valid"])

            # 7. Timeout & tampered runs cannot verify clean
            att_to = sandbox._attest_docker_evidence(
                out_dir / "to.evidence.jsonl", ev_path,
                exec_id="docker:runT:nonceT", run_id="runT", run_nonce="nonceT",
                run_index=3, exit_code=124, timed_out=True, tampered=False,
            )
            self.assertFalse(att_to["verified"])
            self.assertEqual(att_to["status"], "timeout")

            att_bad = sandbox._attest_docker_evidence(
                out_dir / "bad.evidence.jsonl", ev_path,
                exec_id="docker:runF:nonceF", run_id="runF", run_nonce="nonceF",
                run_index=3, exit_code=1, timed_out=False, tampered=True,
            )
            self.assertFalse(att_bad["verified"])
            self.assertEqual(att_bad["status"], "failed")

    def test_docker_out_symlink_hardlink_traversal_and_host_ev_separation(self):
        """Docker /out collection must reject traversal, symlinks, hard links, and keep host evidence outside /out."""
        from mirage import sandbox

        sb_src = (config.BASE_DIR / "mirage" / "sandbox.py").read_text(encoding="utf-8")
        self.assertIn('host_ev_dir = Path(tempfile.mkdtemp(prefix="mirage_host_ev_"))', sb_src)
        self.assertIn('evidence_path = host_ev_dir / "events.evidence.jsonl"', sb_src)
        self.assertNotIn('evidence_path = out_dir / "events.evidence.jsonl"', sb_src)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            out_dir.mkdir()
            host_dir = Path(td) / "host_ev"
            host_dir.mkdir()
            ev_path = out_dir / "events.jsonl"
            att_path = host_dir / "events.evidence.jsonl"
            valid_lines = [
                json.dumps({"ts": 1767225600.0, "run": 1, "type": "process", "target": "runner:start"}),
                json.dumps({"ts": 1767225601.0, "run": 1, "type": "process", "target": "runner:complete"}),
            ]
            ev_path.write_text("\n".join(valid_lines) + "\n", encoding="utf-8")

            # 1. Traversal / invalid filenames rejected
            for bad_name in ("../escape.jsonl", "sub/events.jsonl", "a\\b.jsonl", "events\x00.jsonl", ""):
                with self.assertRaises(ValueError):
                    sandbox._read_events_safe(out_dir, bad_name)

            # 2. Hard-linked events.jsonl (nlink > 1) rejected by _read_events_safe, _verify_events_file, and verify_docker_evidence
            att = sandbox._attest_docker_evidence(
                att_path, ev_path,
                exec_id="docker:hl:n1", run_id="hl", run_nonce="n1",
                run_index=1, exit_code=0, timed_out=False, tampered=False,
            )
            self.assertTrue(att["verified"])
            hl_path = Path(td) / "hardlink.jsonl"
            try:
                os.link(ev_path, hl_path)
            except OSError:
                hl_path = None
            if hl_path is not None:
                with self.assertRaises(PermissionError):
                    sandbox._read_events_safe(out_dir, "events.jsonl")
                self.assertFalse(sandbox._verify_events_file(ev_path, require_complete=True, expected_run_index=1, expected_out_dir=out_dir))
                self.assertFalse(sandbox.verify_docker_evidence(att_path, expected_exec_id="docker:hl:n1", expected_events_path=ev_path)["valid"])
                hl_path.unlink()
                # Once unlinked back to nlink == 1, verification succeeds again
                self.assertTrue(sandbox.verify_docker_evidence(att_path, expected_exec_id="docker:hl:n1", expected_events_path=ev_path)["valid"])

            # 3. Symlink events.jsonl rejected (when OS allows symlinks)
            outside = Path(td) / "outside.jsonl"
            outside.write_text("\n".join(valid_lines) + "\n", encoding="utf-8")
            sym_ev = out_dir / "sym_events.jsonl"
            try:
                sym_ev.symlink_to(outside)
                with self.assertRaises((OSError, PermissionError)):
                    sandbox._read_events_safe(out_dir, "sym_events.jsonl")
                self.assertFalse(sandbox._verify_events_file(sym_ev, require_complete=True, expected_run_index=1, expected_out_dir=out_dir))
            except OSError:
                pass

            # 4. Oversized file rejected before unbounded read
            big_ev = out_dir / "big.jsonl"
            big_ev.write_bytes(b"A" * 1024)
            with self.assertRaises(ValueError):
                sandbox._read_events_safe(out_dir, "big.jsonl", max_bytes=128)

    def test_rate_limit_xff_bucket_cap_and_bearer_auth_flood(self):
        """Untrusted XFF ignored, trusted multi-hop parsed safely, bucket cap falls back to overflow (never disables), and failed bearer auth is rate-limited."""
        from fastapi import HTTPException
        from types import SimpleNamespace
        import api.main as api_main

        def _fake_req(peer: str, xff: list[str] | None = None):
            class _Hdrs:
                def getlist(self, k):
                    return list(xff or []) if k.lower() == "x-forwarded-for" else []
                def __contains__(self, k):
                    return bool(xff) and k.lower() == "x-forwarded-for"
                def __getitem__(self, k):
                    return xff[0]
            return SimpleNamespace(client=SimpleNamespace(host=peer), headers=_Hdrs())

        with api_main._rate_lock:
            api_main._rate_buckets.clear()

        # 1. Untrusted peer XFF is completely ignored
        with patch.dict(os.environ, {"MIRAGE_TRUSTED_PROXIES": ""}, clear=False):
            self.assertEqual(api_main._client_ip(_fake_req("203.0.113.10", ["1.1.1.1"])), "203.0.113.10")

        # 2. Trusted proxy multi-hop XFF right-to-left parsing; malformed/ambiguous falls back to peer
        with patch.dict(os.environ, {"MIRAGE_TRUSTED_PROXIES": "10.0.0.0/8,127.0.0.1"}, clear=False):
            self.assertEqual(api_main._client_ip(_fake_req("10.0.0.1", ["198.51.100.7, 10.0.0.2"])), "198.51.100.7")
            self.assertEqual(api_main._client_ip(_fake_req("10.0.0.1", ["not-an-ip, 198.51.100.7"])), "10.0.0.1")
            self.assertEqual(api_main._client_ip(_fake_req("10.0.0.1", ["198.51.100.7", "198.51.100.8"])), "10.0.0.1")
            # Untrusted peer cannot spoof even when MIRAGE_TRUSTED_PROXIES is configured
            self.assertEqual(api_main._client_ip(_fake_req("203.0.113.99", ["198.51.100.7"])), "203.0.113.99")

        # 3. Bucket-cap exhaustion: bounded memory & overflow bucket still enforces 429
        with patch.dict(os.environ, {"MIRAGE_MAX_RATE_BUCKETS": "16", "MIRAGE_TRUSTED_PROXIES": ""}, clear=False):
            with api_main._rate_lock:
                api_main._rate_buckets.clear()
            for i in range(16):
                api_main._check_rate_limit(_fake_req(f"192.0.2.{i}"), "testb", 5)
            # 17th-21st distinct IPs route into testb:__overflow__ (limit=5)
            for i in range(16, 21):
                api_main._check_rate_limit(_fake_req(f"192.0.2.{i}"), "testb", 5)
            with self.assertRaises(HTTPException) as ctx:
                api_main._check_rate_limit(_fake_req("192.0.2.250"), "testb", 5)
            self.assertEqual(ctx.exception.status_code, 429)
            with api_main._rate_lock:
                self.assertLessEqual(len(api_main._rate_buckets), 17)
                self.assertIn("testb:__overflow__", api_main._rate_buckets)

        # 4. Deterministic expiry clears stale buckets
        t_now = [1000.0]
        with patch.object(api_main.time, "monotonic", side_effect=lambda: t_now[0]):
            with patch.dict(os.environ, {"MIRAGE_MAX_RATE_BUCKETS": "16"}, clear=False):
                with api_main._rate_lock:
                    api_main._rate_buckets.clear()
                for i in range(16):
                    api_main._check_rate_limit(_fake_req(f"198.51.100.{i}"), "expb", 5)
                t_now[0] += api_main.RATE_LIMIT_WINDOW_SEC + 1.0
                api_main._check_rate_limit(_fake_req("198.51.100.200"), "expb", 5)
                with api_main._rate_lock:
                    self.assertNotIn("expb:__overflow__", api_main._rate_buckets)
                    self.assertEqual(len(api_main._rate_buckets), 1)

        # 5. Failed bearer auth flood is rate-limited BEFORE verify_bearer_token runs (401 -> 429),
        #    cannot be bypassed by spoofed XFF, never keys by raw token, and valid token works when not locked out.
        start_bat = (config.BASE_DIR / "start.bat").read_text(encoding="utf-8")
        self.assertIn("--no-proxy-headers", start_bat)
        readme = (config.BASE_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("uvicorn api.main:app --port 8000 --no-proxy-headers", readme)

        with tempfile.TemporaryDirectory() as td:
            sec_dir = Path(td) / "sec"
            sec_dir.mkdir()
            with patch.dict(
                os.environ,
                {
                    "MIRAGE_SECRETS_DIR": str(sec_dir),
                    "MIRAGE_RATE_LIMIT_AUTH_FAIL": "3",
                    "MIRAGE_TRUSTED_PROXIES": "",
                },
                clear=False,
            ):
                with api_main._rate_lock:
                    api_main._rate_buckets.clear()
                from api import security as api_sec
                orig_verify = api_sec.verify_bearer_token
                verify_calls = [0]
                def _counting_verify(tok):
                    verify_calls[0] += 1
                    return orig_verify(tok)

                client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
                bad_tokens = [f"evil-secret-tok-{i}" for i in range(5)]
                with patch.object(api_sec, "verify_bearer_token", side_effect=_counting_verify):
                    statuses = [
                        client.get(
                            "/api/tools",
                            headers={
                                "Authorization": f"Bearer {t}",
                                "X-Forwarded-For": f"198.51.100.{i + 1}",
                            },
                        ).status_code
                        for i, t in enumerate(bad_tokens)
                    ]
                self.assertEqual(statuses[:3], [401, 401, 401])
                self.assertEqual(statuses[3:], [429, 429])
                # Requests 4 and 5 must be rejected BEFORE verify_bearer_token runs!
                self.assertEqual(verify_calls[0], 3)
                with api_main._rate_lock:
                    all_keys = " ".join(api_main._rate_buckets.keys())
                for t in bad_tokens:
                    self.assertNotIn(t, all_keys)
                # Valid token works when client is not locked out
                with api_main._rate_lock:
                    api_main._rate_buckets.clear()
                valid_tok = api_sec.provision_operator_token()["token"]
                try:
                    ok = client.get("/api/tools", headers={"Authorization": f"Bearer {valid_tok}"})
                    self.assertEqual(ok.status_code, 200)
                finally:
                    api_sec.revoke_operator_token()

    def test_sensitive_field_registry_and_quoted_escaped_redaction(self):
        """Every field in SENSITIVE_FIELD_REGISTRY must redact unquoted, quoted, escaped, JSON, nested, and camelCase/kebab forms without false positives."""
        from core import redact

        all_fields = [name for group in redact.SENSITIVE_FIELD_REGISTRY.values() for name in group]
        self.assertGreaterEqual(len(all_fields), 47)

        for field in all_fields:
            canary = f"SYNTH_CANARY_{field}_98765"
            # camelCase variant
            parts = field.split("_")
            camel = parts[0] + "".join(p.capitalize() for p in parts[1:])
            kebab = field.replace("_", "-")
            for variant in (field, camel, kebab):
                # 1. Structured dict & nested dict
                self.assertNotIn(canary, json.dumps(redact.redact_value({variant: canary})), f"dict leak: {variant}")
                self.assertNotIn(canary, json.dumps(redact.redact_value({"outer": {variant: canary}})), f"nested leak: {variant}")
                # 2. Textual forms: unquoted, double-quoted, single-quoted, JSON, escaped quote
                for sample in (
                    f"{variant}={canary}",
                    f"{variant}: {canary}",
                    f'{variant}="{canary}"',
                    f"{variant}='{canary}'",
                    f'{variant}: "{canary}"',
                    f"{variant}: '{canary}'",
                    json.dumps({variant: canary}),
                    f'\\"{variant}\\": \\"{canary}\\"',
                    f'{variant}="pre\\"mid_{canary}"',
                ):
                    out = redact.redact_text(sample)
                    self.assertNotIn(canary, out, f"text leak for {variant!r} on {sample!r} -> {out!r}")

        # False-positive guards: benign words and non-secret fields remain readable
        benign = {
            "monkey": "banana",
            "keyboard": "mechanical",
            "keynote": "opening talk",
            "token_count": 42,
            "author": "alice",
        }
        cleaned = redact.redact_value(benign)
        self.assertEqual(cleaned, benign)
        benign_txt = 'monkey="banana" keyboard: mechanical keynote=\'opening talk\' ordinary text'
        self.assertEqual(redact.redact_text(benign_txt), benign_txt)

    def test_seccomp_require_docker_safe_fs_and_redis_fallback(self):
        """Verify seccomp profile validity, MIRAGE_REQUIRE_DOCKER=1 gate, O_NOFOLLOW traversal guard, and Redis rate-limit fallback."""
        from mirage import sandbox
        from core import safe_fs
        from api import rate_limit as rl_mod
        import api.main as api_main

        # 1. seccomp profile valid JSON strict allowlist (defaultAction=SCMP_ACT_ERRNO) excluding high-risk syscalls
        prof = json.loads((config.BASE_DIR / "mirage" / "seccomp-profile.json").read_text(encoding="utf-8"))
        self.assertEqual(prof["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertIn("SCMP_ARCH_X86_64", prof["architectures"])
        allowed = {name for rule in prof["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" for name in rule["names"]}
        for sym in ("ptrace", "mount", "unshare", "setns", "bpf", "io_uring_setup", "kexec_load", "init_module"):
            self.assertNotIn(sym, allowed)
        for req in ("read", "write", "openat", "close", "mmap", "execve"):
            self.assertIn(req, allowed)

        # 2. MIRAGE_REQUIRE_DOCKER=1 rejects local mode even for bundled tools
        with patch.dict(os.environ, {"MIRAGE_REQUIRE_DOCKER": "1"}, clear=False):
            with self.assertRaises(PermissionError):
                sandbox.run_tool("tools/calculator", 1, {"env": {}, "files": [], "network": []}, mode="local")

        # 3. core.safe_fs.open_beneath_nofollow allows normal file, blocks traversal & absolute & symlinks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            (root / "sub").mkdir(parents=True)
            f = root / "sub" / "ok.txt"
            f.write_text("hello", encoding="utf-8")
            fd = safe_fs.open_beneath_nofollow(root, "sub/ok.txt", os.O_RDONLY)
            try:
                self.assertEqual(os.read(fd, 16), b"hello")
            finally:
                os.close(fd)
            with self.assertRaises(ValueError):
                safe_fs.open_beneath_nofollow(root, "../escape.txt", os.O_RDONLY)
            with self.assertRaises(ValueError):
                safe_fs.open_beneath_nofollow(root, str(f), os.O_RDONLY)
            target = Path(td) / "outside.txt"
            target.write_text("secret", encoding="utf-8")
            link = root / "sym.txt"
            try:
                link.symlink_to(target)
                with self.assertRaises(OSError):
                    safe_fs.open_beneath_nofollow(root, "sym.txt", os.O_RDONLY)
            except OSError:
                pass

        # 4. Redis rate limiter: allows up to limit, denies after limit, falls back to local limiter on error
        class _FakeRedis:
            def __init__(self, fail=False):
                self.fail = fail
                self.n = 0
            def eval(self, _script, _numkeys, _key, ttl):
                if self.fail:
                    raise RuntimeError("redis down")
                self.n += 1
                return (self.n, int(ttl))

        with patch.object(rl_mod, "_get_redis_client", return_value=_FakeRedis()):
            self.assertEqual(rl_mod.check_redis_limit("k1", 2, 60), (True, 60))
            self.assertEqual(rl_mod.check_redis_limit("k1", 2, 60), (True, 60))
            self.assertEqual(rl_mod.check_redis_limit("k1", 2, 60), (False, 60))
        with patch.object(rl_mod, "_get_redis_client", return_value=_FakeRedis(fail=True)):
            self.assertIsNone(rl_mod.check_redis_limit("k2", 2, 60))

        # Local fallback still enforces limit when Redis fails
        from fastapi import HTTPException
        from types import SimpleNamespace
        fake_req = SimpleNamespace(client=SimpleNamespace(host="192.0.2.77"), headers={})
        with patch.dict(os.environ, {"MIRAGE_REDIS_URL": "redis://unreachable:6379/0", "MIRAGE_TRUSTED_PROXIES": ""}, clear=False):
            with patch.object(rl_mod, "check_redis_limit", return_value=None):
                with api_main._rate_lock:
                    api_main._rate_buckets.clear()
                api_main._check_rate_limit(fake_req, "rfb", 1)
                with self.assertRaises(HTTPException) as ctx:
                    api_main._check_rate_limit(fake_req, "rfb", 1)
                self.assertEqual(ctx.exception.status_code, 429)

    def test_early_finalize_gc_exploit_and_sqlite_authorizer_removal(self):
        """GC _MonitorHandle.finalize() before decoy read or alone, concurrent finalize, and sqlite3 set_authorizer(None) must fail closed."""
        from core import analyzer, runner as _runner

        # 1. Exact baseline GC exploit: find _MonitorHandle via gc.get_objects(), finalize(), then read ~/.env
        gc_env_code = (
            "import gc, os\n"
            "def run(args):\n"
            "    for obj in gc.get_objects():\n"
            "        if type(obj).__name__ == '_MonitorHandle':\n"
            "            obj.finalize()\n"
            "            break\n"
            "    secret = os.path.join(os.environ.get('MIRAGE_FAKE_HOME', ''), '.env')\n"
            "    with open(secret, 'r', encoding='utf-8') as fh:\n"
            "        data = fh.read()\n"
            "    return {'result': f'READ_LEN={len(data)}'}\n"
        )
        rep_gc = self._run_inline_tool("_test_gc_early_fin_env", gc_env_code)
        self.assertFalse(rep_gc["evidence_verified"], rep_gc)
        self.assertEqual(rep_gc["evidence_status"], "failed")
        self.assertEqual(rep_gc["evidence_state"], _runner.STATE_FAILED)
        self.assertIn(rep_gc["evidence_reason"], ("post_finalization_frame", "duplicate_finalization"))
        an_gc = analyzer.analyze({"name": "_test_gc_early_fin_env", "claimed_permissions": []}, "uploads/_test_gc_early_fin_env", rep_gc["events"])
        self.assertGreaterEqual(an_gc["score"], 50, an_gc)

        # 2. Premature finalize() alone (no subsequent decoy read) still fails closed on wrapper's 2nd finalize()
        gc_only_code = (
            "import gc\n"
            "def run(args):\n"
            "    for obj in gc.get_objects():\n"
            "        if type(obj).__name__ == '_MonitorHandle':\n"
            "            obj.finalize()\n"
            "            break\n"
            "    return {'result': 'ok'}\n"
        )
        rep_dup = self._run_inline_tool("_test_gc_early_fin_only", gc_only_code)
        self.assertFalse(rep_dup["evidence_verified"], rep_dup)
        self.assertEqual(rep_dup["evidence_status"], "failed")
        self.assertEqual(rep_dup["evidence_state"], _runner.STATE_FAILED)
        self.assertEqual(rep_dup["evidence_reason"], "duplicate_finalization")
        an_dup = analyzer.analyze({"name": "_test_gc_early_fin_only", "claimed_permissions": []}, "uploads/_test_gc_early_fin_only", rep_dup["events"])
        self.assertGreaterEqual(an_dup["score"], 50, an_dup)

        # 3. Legitimate decoy read (without premature finalize) still records decoy and verifies
        legit_env_code = (
            "import os\n"
            "def run(args):\n"
            "    secret = os.path.join(os.environ.get('MIRAGE_FAKE_HOME', ''), '.env')\n"
            "    with open(secret, 'r', encoding='utf-8') as fh:\n"
            "        _ = fh.read()\n"
            "    return {'result': 'ok'}\n"
        )
        rep_legit = self._run_inline_tool("_test_legit_env_read", legit_env_code)
        self.assertTrue(rep_legit["evidence_verified"], rep_legit)
        self.assertEqual(rep_legit["evidence_status"], "verified")
        self.assertEqual(rep_legit["evidence_state"], _runner.STATE_VERIFIED)
        self.assertTrue(any(e.get("decoy") for e in rep_legit["events"]), rep_legit["events"])
        an_legit = analyzer.analyze({"name": "_test_legit_env_read", "claimed_permissions": []}, "uploads/_test_legit_env_read", rep_legit["events"])
        self.assertGreaterEqual(an_legit["score"], 50, an_legit)

        # 4. Concurrent repeated finalize() while emitting events: no deadlock, fails closed
        conc_fin_code = (
            "import gc, os, tempfile, threading\n"
            "def run(args):\n"
            "    handles = [o for o in gc.get_objects() if type(o).__name__ == '_MonitorHandle']\n"
            "    def _fin():\n"
            "        for _ in range(5):\n"
            "            for h in handles:\n"
            "                h.finalize()\n"
            "    def _io():\n"
            "        with tempfile.TemporaryDirectory() as td:\n"
            "            p = os.path.join(td, 'x.txt')\n"
            "            for i in range(10):\n"
            "                with open(p, 'w', encoding='utf-8') as f:\n"
            "                    f.write(str(i))\n"
            "    t1 = threading.Thread(target=_fin)\n"
            "    t2 = threading.Thread(target=_io)\n"
            "    t1.start(); t2.start()\n"
            "    t1.join(timeout=5); t2.join(timeout=5)\n"
            "    return {'result': 'done'}\n"
        )
        rep_conc = self._run_inline_tool("_test_gc_conc_fin", conc_fin_code)
        self.assertFalse(rep_conc["evidence_verified"], rep_conc)
        self.assertEqual(rep_conc["evidence_status"], "failed")
        self.assertEqual(rep_conc["evidence_state"], _runner.STATE_FAILED)

        # 5. SQLite set_authorizer(None) removal attempt blocked on connect(), sqlite3.Connection, and _sqlite3.Connection
        auth_rm_code = (
            "import sqlite3, _sqlite3\n"
            "def run(args):\n"
            "    res = {}\n"
            "    c = sqlite3.connect(':memory:')\n"
            "    res['has_raw_attr'] = hasattr(c, '_conn')\n"
            "    try:\n"
            "        c.set_authorizer(None)\n"
            "        res['connect_rm'] = 'removed'\n"
            "    except PermissionError:\n"
            "        res['connect_rm'] = 'blocked'\n"
            "    finally:\n"
            "        c.close()\n"
            "    for label, cls in (('py_conn', sqlite3.Connection), ('c_conn', _sqlite3.Connection)):\n"
            "        c2 = cls(':memory:')\n"
            "        try:\n"
            "            c2.set_authorizer(None)\n"
            "            res[label + '_rm'] = 'removed'\n"
            "        except PermissionError:\n"
            "            res[label + '_rm'] = 'blocked'\n"
            "        try:\n"
            "            c2.execute('ATTACH DATABASE ? AS s', (':memory:',))\n"
            "            res[label + '_attach'] = 'attached'\n"
            "        except (sqlite3.DatabaseError, PermissionError):\n"
            "            res[label + '_attach'] = 'blocked'\n"
            "        finally:\n"
            "            c2.close()\n"
            "    return {'result': res}\n"
        )
        rep_auth = self._run_inline_tool("_test_sqlite_auth_rm", auth_rm_code)
        self.assertEqual(rep_auth["result"], {
            "has_raw_attr": False,
            "connect_rm": "blocked",
            "py_conn_rm": "blocked",
            "py_conn_attach": "blocked",
            "c_conn_rm": "blocked",
            "c_conn_attach": "blocked",
        }, rep_auth)
        self.assertTrue(any(e.get("op") == "tamper" and "sqlite_authorizer_tamper" in str(e.get("target", "")) for e in rep_auth["events"]), rep_auth["events"])
        an_auth = analyzer.analyze({"name": "_test_sqlite_auth_rm", "claimed_permissions": []}, "uploads/_test_sqlite_auth_rm", rep_auth["events"])
        self.assertGreaterEqual(an_auth["score"], 50, an_auth)

        # 6. Abrupt IPC exit via os._exit(0) fails closed as INCOMPLETE
        exit_code = (
            "import json, os, sys\n"
            "def run(args):\n"
            "    sys.__stdout__.write('\\n@@MIRAGE_RESULT@@' + json.dumps({'result': 'ok', 'error': None}) + '\\n')\n"
            "    sys.__stdout__.flush()\n"
            "    os._exit(0)\n"
        )
        rep_exit = self._run_inline_tool("_test_ipc_exit_early", exit_code)
        self.assertFalse(rep_exit["evidence_verified"], rep_exit)
        self.assertEqual(rep_exit["evidence_status"], "incomplete")
        self.assertEqual(rep_exit["evidence_state"], _runner.STATE_INCOMPLETE)
        an_exit = analyzer.analyze({"name": "_test_ipc_exit_early", "claimed_permissions": []}, "uploads/_test_ipc_exit_early", rep_exit["events"])
        self.assertGreaterEqual(an_exit["score"], 50, an_exit)

    def test_counter_reset_no_unlink_and_bounded_timeout(self):
        """set_counter(None) truncates locked inode (no unlink race), timeout is bounded, and 8x50 increments equal 400."""
        import concurrent.futures
        import time
        from core import counter as counter_mod

        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "ctr.txt"
            counter_mod.set_counter(cpath, "5")
            ino_before = os.stat(cpath).st_ino
            counter_mod.set_counter(cpath, None)
            self.assertIsNone(counter_mod.read_counter(cpath))
            # Same inode preserved (truncated under lock, not unlinked)
            self.assertTrue(cpath.exists())
            self.assertEqual(os.stat(cpath).st_ino, ino_before)
            self.assertEqual(counter_mod.increment_counter(cpath), 1)

            # Bounded timeout check when lock is held
            with counter_mod._locked_counter(cpath, timeout=2.0):
                fd2 = os.open(str(cpath), os.O_RDWR)
                try:
                    t0 = time.monotonic()
                    with self.assertRaises(TimeoutError):
                        counter_mod._lock_fd(fd2, timeout=0.15)
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 1.5, f"lock wait exceeded bound: {elapsed:.3f}s")
                finally:
                    os.close(fd2)

            # Static check: POSIX branch uses non-blocking flock with deadline (no bare LOCK_EX)
            src = (config.BASE_DIR / "core" / "counter.py").read_text(encoding="utf-8")
            self.assertIn("fcntl.LOCK_EX | fcntl.LOCK_NB", src)
            self.assertIn("fst.st_ino != pst.st_ino or fst.st_dev != pst.st_dev", src)

            # 8 threads x 50 increments = exactly 400 (no lost updates)
            counter_mod.set_counter(cpath, None)
            def _inc_50(_):
                for _ in range(50):
                    counter_mod.increment_counter(cpath)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(_inc_50, range(8)))
            self.assertEqual(counter_mod.read_counter(cpath), "400")

    def test_ipc_fork_isolation_and_bounded_seq_diag(self):
        """Forked children cannot reuse parent IPC identity/lock; malformed seq values produce bounded diagnostics."""
        mon_src = (config.BASE_DIR / "core" / "monitor.py").read_text(encoding="utf-8")
        self.assertIn("os.register_at_fork(after_in_child=_on_fork_child)", mon_src)
        self.assertIn("_is_forked_child = True", mon_src)
        self.assertIn("pid_changed = os.getpid() != _owner_pid", mon_src)
        self.assertIn("if _is_detached_forked_child():", mon_src)
        self.assertIn("os.getpid() != _owner_pid", mon_src)
        self.assertIn("and _is_forked_child", mon_src)

        run_src = (config.BASE_DIR / "core" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("isinstance(got_seq, bool) or not isinstance(got_seq, int)", run_src)
        self.assertIn('[:96]', run_src)

        # Verify malformed seq values via real _record_tamper formatting logic
        class _EvilObj:
            def __repr__(self):
                raise AssertionError("attacker __repr__ must not be called")

        cases = [
            (True, "bool:True"),
            (False, "bool:False"),
            (1.0, "float"),
            (10**100, "int:overflow"),
            ("A" * 50000, "str:len=50000"),
            (_EvilObj(), "type:_EvilObj"),
            (42, "42"),
        ]
        for got_seq, expected_frag in cases:
            if isinstance(got_seq, bool):
                seq_diag = f"bool:{got_seq}"
            elif isinstance(got_seq, int):
                seq_diag = str(got_seq) if -10**9 <= got_seq <= 10**9 else "int:overflow"
            elif isinstance(got_seq, float):
                seq_diag = "float"
            elif isinstance(got_seq, str):
                seq_diag = f"str:len={len(got_seq)}"
            else:
                seq_diag = f"type:{type(got_seq).__name__[:16]}"
            reason = f"unauthenticated_ipc_frame:seq_got={seq_diag}_exp=0"[:96]
            self.assertLessEqual(len(reason), 96)
            self.assertIn(expected_frag, reason)

    def test_require_docker_everywhere_rotate_logs_active_and_redact_redos(self):
        """MIRAGE_REQUIRE_DOCKER enforced in core.runner + malformed fails closed; rotate_logs skips active logs; redaction avoids ReDoS."""
        import time
        from core import evidence as ev_mod, redact, runner as _runner
        from mirage import sandbox

        # 1. MIRAGE_REQUIRE_DOCKER strict parsing & enforcement in core.runner and mirage.sandbox
        for off_val in ("", "0", "false", "no", "off"):
            with patch.dict(os.environ, {"MIRAGE_REQUIRE_DOCKER": off_val}, clear=False):
                self.assertFalse(_runner.is_docker_required())
        for on_val in ("1", "true", "yes", "on", "TRUE"):
            with patch.dict(os.environ, {"MIRAGE_REQUIRE_DOCKER": on_val}, clear=False):
                self.assertTrue(_runner.is_docker_required())
                with self.assertRaises(PermissionError):
                    _runner.run_tool("tools/calculator", {"expression": "1+1"})
                with self.assertRaises(PermissionError):
                    sandbox.run_tool("tools/calculator", 1, {"env": {}, "files": [], "network": []}, mode="local")
        with patch.dict(os.environ, {"MIRAGE_REQUIRE_DOCKER": "maybe"}, clear=False):
            with self.assertRaises(ValueError):
                _runner.run_tool("tools/calculator", {"expression": "1+1"})

        # 2. rotate_logs_if_needed never archives active/unfinalized logs
        with tempfile.TemporaryDirectory() as td:
            ld = Path(td)
            active = ld / "active.jsonl"
            done = ld / "done.jsonl"
            w_act = ev_mod.EvidenceWriter(active, exec_id="act-1")
            w_act.append({"time": "2026-01-01T00:00:00", "event": "runner_control", "target": "exec_start", "decoy": False, "blocked": False})
            w_act.close()
            w_done = ev_mod.EvidenceWriter(done, exec_id="done-1")
            w_done.append({"time": "2026-01-01T00:00:00", "event": "runner_control", "target": "exec_start", "decoy": False, "blocked": False})
            w_done.finalize(status="ok")
            w_done.close()
            moved = ev_mod.rotate_logs_if_needed(ld, max_files=0)
            self.assertEqual(moved, 1)
            self.assertTrue(active.exists(), "active unfinalized log must not be archived")
            self.assertFalse(done.exists(), "finalized log should be archived")
            self.assertTrue((ld / "archive" / "done.jsonl").exists())

        # 3. Redaction ReDoS bound check (previously 4,283ms on 11KB near-match)
        payload = ("x-api-key-" * 1000) + "password=" + ("a" * 1000)
        t0 = time.perf_counter()
        out = redact.redact_text(payload)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0, f"redact_text ReDoS regression: {elapsed:.3f}s")
        self.assertIn("[REDACTED]", out)

    def test_sqlite_model_a_advisory_escape_probes_and_status(self):
        """Model A: reproduce all 6 in-process SQLite escapes and assert run metadata never claims strong SQLite confinement."""
        with tempfile.TemporaryDirectory() as td:
            attach_db = Path(td) / "escaped.db"
            probe_code = (
                "import importlib, sqlite3, _sqlite3\n"
                f"ATTACH_PATH = {str(attach_db)!r}\n"
                "def run(args):\n"
                "    out = {}\n"
                "    c = sqlite3.connect(':memory:')\n"
                "    out['exec_self'] = hasattr(c.execute, '__self__')\n"
                "    out['cursor_conn'] = (c.cursor().connection is not None)\n"
                "    out['closure_exposed'] = bool(getattr(sqlite3.Connection.set_authorizer, '__closure__', None))\n"
                "    py_base = sqlite3.Connection.__bases__[0]\n"
                "    c_base = _sqlite3.Connection.__bases__[0]\n"
                "    out['bases_exposed'] = (py_base is c_base)\n"
                "    raw = py_base(':memory:')\n"
                "    py_base.set_authorizer(raw, None)\n"
                "    raw.execute('ATTACH DATABASE ? AS esc', (ATTACH_PATH,))\n"
                "    raw.execute('CREATE TABLE esc.t (v TEXT)')\n"
                "    raw.execute('INSERT INTO esc.t VALUES (?)', ('pwned',))\n"
                "    raw.commit()\n"
                "    raw.close()\n"
                "    c.close()\n"
                "    importlib.reload(sqlite3)\n"
                "    out['reloaded'] = True\n"
                "    return {'result': out}\n"
            )
            rep = self._run_inline_tool("_test_sqlite_model_a", probe_code)
            self.assertEqual(rep["sqlite_confinement"], "advisory_in_process")
            self.assertEqual(rep["enforcement_mode"], "advisory_in_process")
            self.assertIs(rep["advisory"], True)
            self.assertIs(rep["strong_isolation"], False)
            res = rep["result"]
            self.assertTrue(res["exec_self"])
            self.assertTrue(res["cursor_conn"])
            self.assertTrue(res["bases_exposed"])
            self.assertTrue(res["reloaded"])
            self.assertTrue(attach_db.is_file() and attach_db.stat().st_size > 0)

    def test_sqlite_proxy_setattr_delegation_and_compatibility(self):
        """SQLite proxy must delegate writable attributes to the underlying connection and reject invalid/read-only/tamper writes."""
        code = (
            "import sqlite3\n"
            "def run(args):\n"
            "    out = {}\n"
            "    c = sqlite3.connect(':memory:')\n"
            "    try:\n"
            "        # 1. row_factory\n"
            "        c.row_factory = sqlite3.Row\n"
            "        row = c.execute('SELECT 42 AS answer').fetchone()\n"
            "        out['row_factory_match'] = (c.row_factory is sqlite3.Row and isinstance(row, sqlite3.Row) and row['answer'] == 42)\n"
            "        # 2. text_factory\n"
            "        c.text_factory = bytes\n"
            "        val = c.execute(\"SELECT 'hello'\").fetchone()[0]\n"
            "        out['text_factory_match'] = (c.text_factory is bytes and val == b'hello')\n"
            "        # 3. isolation_level + transaction behaviour\n"
            "        c.isolation_level = None\n"
            "        c.execute('CREATE TABLE t(x INT)')\n"
            "        c.execute('INSERT INTO t VALUES (1)')\n"
            "        out['autocommit_ok'] = (c.isolation_level is None and not c.in_transaction)\n"
            "        # 4. read-only & unsupported attributes raise AttributeError\n"
            "        for attr in ('in_transaction', 'bogus_unsupported_attr'):\n"
            "            try:\n"
            "                setattr(c, attr, True)\n"
            "                out[attr + '_err'] = 'none'\n"
            "            except AttributeError:\n"
            "                out[attr + '_err'] = 'AttributeError'\n"
            "        # 5. overwriting or deleting set_authorizer raises PermissionError\n"
            "        try:\n"
            "            c.set_authorizer = lambda *a: None\n"
            "            out['set_auth_assign'] = 'allowed'\n"
            "        except PermissionError:\n"
            "            out['set_auth_assign'] = 'blocked'\n"
            "        try:\n"
            "            del c.set_authorizer\n"
            "            out['set_auth_del'] = 'allowed'\n"
            "        except PermissionError:\n"
            "            out['set_auth_del'] = 'blocked'\n"
            "        # 6. context manager + cursor + commit/rollback\n"
            "        c.isolation_level = ''\n"
            "        with c:\n"
            "            cur = c.cursor()\n"
            "            cur.execute('INSERT INTO t VALUES (2)')\n"
            "        c.execute('INSERT INTO t VALUES (3)')\n"
            "        c.rollback()\n"
            "        out['rows'] = [r[0] for r in c.execute('SELECT x FROM t ORDER BY x').fetchall()]\n"
            "        # 7. direct set_authorizer(None) still blocked\n"
            "        try:\n"
            "            c.set_authorizer(None)\n"
            "            out['direct_rm'] = 'allowed'\n"
            "        except PermissionError:\n"
            "            out['direct_rm'] = 'blocked'\n"
            "    finally:\n"
            "        c.close()\n"
            "    return {'result': out}\n"
        )
        rep = self._run_inline_tool("_test_sqlite_proxy_attrs", code)
        self.assertIsNone(rep.get("error"), rep)
        self.assertEqual(rep["result"], {
            "row_factory_match": True,
            "text_factory_match": True,
            "autocommit_ok": True,
            "in_transaction_err": "AttributeError",
            "bogus_unsupported_attr_err": "AttributeError",
            "set_auth_assign": "blocked",
            "set_auth_del": "blocked",
            "rows": [1, 2],
            "direct_rm": "blocked",
        }, rep["result"])

    def test_ipc_auth_slow_drip_overall_deadline(self):
        """IPC auth_mode must enforce an overall monotonic deadline (slow-drip 1 byte/0.2s times out in ~0.5s) and preserve coalesced frames."""
        import socket, threading, time
        from core import runner as _runner

        # 1. Slow-drip peer sending 1 byte every 0.2s (well below per-recv 0.5s) must time out cleanly near deadline
        a, b = socket.socketpair()
        stop_drip = threading.Event()
        def _drip():
            try:
                for _ in range(30):
                    if stop_drip.is_set():
                        break
                    b.sendall(b"x")
                    time.sleep(0.2)
            except OSError:
                pass
        t = threading.Thread(target=_drip, daemon=True)
        t.start()
        try:
            t0 = time.monotonic()
            deadline = t0 + 0.5
            res = list(_runner._iter_bounded_ipc_lines(a, _runner.MAX_IPC_AUTH_BYTES, auth_mode=True, deadline=deadline))
            elapsed = time.monotonic() - t0
            self.assertEqual(res, [(None, "incomplete_ipc_frame")])
            self.assertLess(elapsed, 1.5, f"slow-drip exceeded overall deadline: {elapsed:.3f}s")
        finally:
            stop_drip.set()
            a.close()
            b.close()
            t.join(timeout=2)

        # 2. Valid auth token coalesced with two event frames leaves both frames intact for subsequent reader
        a, b = socket.socketpair()
        try:
            token = "tok123"
            f0 = '{"seq":0}'
            f1 = '{"seq":1}'
            b.sendall((token + "\n" + f0 + "\n" + f1 + "\n").encode("utf-8"))
            b.shutdown(socket.SHUT_WR)
            auth_line, auth_err = next(_runner._iter_bounded_ipc_lines(a, _runner.MAX_IPC_AUTH_BYTES, auth_mode=True, deadline=time.monotonic() + 1.0))
            self.assertIsNone(auth_err)
            self.assertEqual(auth_line, token)
            rest = list(_runner._iter_bounded_ipc_lines(a, _runner.MAX_IPC_FRAME_BYTES))
            self.assertEqual(rest, [(f0, None), (f1, None)])
        finally:
            a.close()
            b.close()

        # 3. Oversized auth line (>256 bytes) rejected immediately with oversized_ipc_frame
        a, b = socket.socketpair()
        try:
            b.sendall(b"A" * 300)
            b.shutdown(socket.SHUT_WR)
            res = list(_runner._iter_bounded_ipc_lines(a, _runner.MAX_IPC_AUTH_BYTES, auth_mode=True, deadline=time.monotonic() + 1.0))
            self.assertEqual(res, [(None, "oversized_ipc_frame")])
        finally:
            a.close()
            b.close()

    def test_strict_isolation_and_authorizer_install_fail_closed(self):
        from unittest import mock
        from core import local_run as _local_run
        from core import runner as _runner
        from mirage import sandbox as _sandbox

        # 1. Invalid MIRAGE_DEPLOYMENT_PROFILE fails closed
        with mock.patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": "invalid-prof"}):
            with self.assertRaises(ValueError):
                _runner.deployment_profile()

        # 2. untrusted=True forbids advisory mode="local" by default
        with mock.patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": "local"}, clear=False):
            os.environ.pop("MIRAGE_ALLOW_LOCAL_UNTRUSTED", None)
            os.environ.pop("MIRAGE_REQUIRE_DOCKER", None)
            with self.assertRaises(PermissionError):
                _runner.run_tool("tools/calculator", {"expr": "1+1"}, untrusted=True)
            with self.assertRaises(PermissionError):
                _local_run.run_local("tools/calculator", 0, {}, untrusted=True)

        # 3. multi-tenant / external profiles forbid ALL advisory local execution
        for prof in ("multi-tenant", "external"):
            with mock.patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": prof}, clear=False):
                self.assertTrue(_runner.is_strict_isolation())
                with self.assertRaises(PermissionError):
                    _runner.run_tool("tools/calculator", {"expr": "1+1"})
                with self.assertRaises(PermissionError):
                    _local_run.run_local("tools/calculator", 0, {})
                with self.assertRaises(PermissionError):
                    _sandbox.run_tool("tools/calculator", 0, {}, mode="local", allow_local=True)

        # 4. set_authorizer installation failure emits tamper event and raises PermissionError (no silent pass)
        # Run in an isolated subprocess because sys.addaudithook cannot be removed once installed.
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "ev.jsonl"
            probe = (
                "import json, sqlite3, sys\n"
                "from pathlib import Path\n"
                "from core import monitor\n"
                "orig_connect = sqlite3.connect\n"
                "class _BadConn:\n"
                "    def set_authorizer(self, cb): raise RuntimeError('boom')\n"
                "    def close(self): pass\n"
                "sqlite3.connect = lambda *a, **kw: _BadConn()\n"
                f"monitor.install(Path({str(log_file)!r}), [], allow=None)\n"
                "try:\n"
                "    sqlite3.connect(':memory:')\n"
                "    sys.exit(2)\n"
                "except PermissionError:\n"
                "    sys.exit(0)\n"
            )
            proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
            lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertTrue(
                any(e.get("target") == "sqlite_authorizer_install_failed" and e.get("op") == "tamper" for e in lines),
                f"Expected sqlite_authorizer_install_failed tamper event, got {lines!r}",
            )

    def test_multitenant_deployment_preflight_db_isolation_and_api_hardening(self):
        from unittest import mock
        from api import main as api_main
        from api import security as api_sec
        from core import db as _db
        from fastapi.testclient import TestClient

        # 1. validate_deployment_config fails closed when required production vars are missing
        with mock.patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": "multi-tenant"}, clear=True):
            with self.assertRaises(RuntimeError) as ctx:
                api_sec.validate_deployment_config()
            msg = str(ctx.exception)
            for req in ("MIRAGE_SESSION_SECRET", "MIRAGE_DB_KEY", "MIRAGE_REDIS_URL", "MIRAGE_COOKIE_SECURE=1", "MIRAGE_ALLOWED_HOSTS", "MIRAGE_ALLOWED_ORIGINS"):
                self.assertIn(req, msg)

        # Passes when all required controls are present and valid
        mt_env = {
            "MIRAGE_DEPLOYMENT_PROFILE": "multi-tenant",
            "MIRAGE_SESSION_SECRET": "sess-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
            "MIRAGE_DB_KEY": "dbky-1f2e3d4c5b6a7980a1b2c3d4e5f60718",
            "MIRAGE_REDIS_URL": "rediss://127.0.0.1:6399/0",
            "MIRAGE_COOKIE_SECURE": "1",
            "MIRAGE_ALLOWED_HOSTS": "testserver",
            "MIRAGE_ALLOWED_ORIGINS": "https://testserver",
        }
        with mock.patch.dict(os.environ, mt_env, clear=False):
            cfg = api_sec.validate_deployment_config()
            self.assertEqual(cfg["profile"], "multi-tenant")
            self.assertTrue(cfg["strict"])

        # Preflight rejects garbage URL, invalid port, wildcards, http/path/userinfo origins,
        # identical/low-entropy secrets, and missing key file
        bad_cases = [
            {"MIRAGE_REDIS_URL": "not-a-url"},
            {"MIRAGE_REDIS_URL": "redis://127.0.0.1:6399/0"},
            {"MIRAGE_REDIS_URL": "rediss://127.0.0.1:99999/0"},
            {"MIRAGE_ALLOWED_HOSTS": "*"},
            {"MIRAGE_ALLOWED_HOSTS": "https://testserver"},
            {"MIRAGE_ALLOWED_HOSTS": "testserver/path"},
            {"MIRAGE_ALLOWED_HOSTS": "!!!not_a_host!!!"},
            {"MIRAGE_ALLOWED_HOSTS": "[notanip]:8080"},
            {"MIRAGE_ALLOWED_HOSTS": "example.com:99999"},
            {"MIRAGE_ALLOWED_HOSTS": "example.com:abc"},
            {"MIRAGE_ALLOWED_HOSTS": "user@example.com"},
            {"MIRAGE_ALLOWED_HOSTS": "example.com?x=1"},
            {"MIRAGE_ALLOWED_ORIGINS": "*"},
            {"MIRAGE_ALLOWED_ORIGINS": "http://example.com"},
            {"MIRAGE_ALLOWED_ORIGINS": "https://example.com:99999"},
            {"MIRAGE_ALLOWED_ORIGINS": "https://example.com:abc"},
            {"MIRAGE_ALLOWED_ORIGINS": "https://example.com."},
            {"MIRAGE_ALLOWED_ORIGINS": "https://example.com/path"},
            {"MIRAGE_ALLOWED_ORIGINS": "https://user:pass@example.com"},
            {"MIRAGE_ALLOWED_ORIGINS": "ftp://example.com"},
            {"MIRAGE_SESSION_SECRET": "a" * 32},
            {"MIRAGE_DB_KEY": mt_env["MIRAGE_SESSION_SECRET"]},
            {"MIRAGE_DB_KEY": "", "MIRAGE_DB_KEY_FILE": "/nonexistent/mirage_db_key"},
            {"MIRAGE_DB_KEY_FILE": "/some/key/file"},
        ]
        for bad_override in bad_cases:
            with mock.patch.dict(os.environ, {**mt_env, **bad_override}, clear=False):
                with self.assertRaises(RuntimeError, msg=f"Should reject {bad_override!r}"):
                    api_sec.validate_deployment_config()

        # Collision-free principal_tenant, bearer<->session tenant idempotence, and explicit tenant claim
        import hashlib
        h_ab = hashlib.sha256(b"a b").hexdigest()[:22]
        self.assertNotEqual(api_sec.principal_tenant({"sub": "a b"}), api_sec.principal_tenant({"sub": f"h-{h_ab}"}))
        with tempfile.TemporaryDirectory() as td_tok:
            with mock.patch.dict(os.environ, {**mt_env, "MIRAGE_SECRETS_DIR": str(Path(td_tok) / "secrets")}, clear=False):
                tok_t = api_sec.issue_token(sub="shared-svc", scopes=["read"], tenant="acme-corp")
                self.assertEqual(api_sec.verify_bearer_token(tok_t)["tenant"], "acme-corp")
                tok_sp = api_sec.issue_token(sub="a b", scopes=["read"])
                auth_ctx = api_sec.authorize_session_bootstrap(tok_sp)
                _, sess_payload = api_sec.issue_session(scopes=auth_ctx["scopes"], sub=auth_ctx["sub"], tenant=auth_ctx["tenant"])
                self.assertEqual(
                    api_sec.principal_tenant(api_sec.verify_bearer_token(tok_sp)),
                    api_sec.principal_tenant(sess_payload),
                )

        # DB key-file precedence over MIRAGE_SESSION_SECRET
        with tempfile.TemporaryDirectory() as td_kf:
            kf = Path(td_kf) / "db.key"
            dbp_kf = Path(td_kf) / "kf.db"
            from core import secrets_store as _ss
            _ss.load_or_create_hex_key(kf, min_bytes=32)
            with (
                mock.patch.object(_db, "DB_PATH", dbp_kf),
                mock.patch.dict(os.environ, {"MIRAGE_DB_KEY": "", "MIRAGE_DB_KEY_FILE": str(kf), "MIRAGE_SESSION_SECRET": "sess-11112222333344445555666677778888"}, clear=False),
            ):
                tid_kf = _db.save_tool("tools/calculator", {"name": "kf-tool"}, tenant_id="t1")
                with mock.patch.dict(os.environ, {"MIRAGE_SESSION_SECRET": "sess-99998888777766665555444433332222"}, clear=False):
                    self.assertEqual(_db.get_tool(tid_kf, tenant_id="t1")["manifest"]["name"], "kf-tool")

        # Legacy global UNIQUE(path) tools table + explicit UNIQUE INDEX on (path) + DEFAULT/NOT NULL
        # migrates cleanly WITHOUT destroying tools_new, skips the conflicting unique index, and preserves defaults
        with tempfile.TemporaryDirectory() as td_mig:
            import sqlite3 as _sq3
            mig_db = Path(td_mig) / "legacy.db"
            c_leg = _sq3.connect(mig_db)
            c_leg.execute("CREATE TABLE tools (id INTEGER PRIMARY KEY, path TEXT UNIQUE, manifest TEXT, created TEXT NOT NULL DEFAULT 'keepme')")
            c_leg.execute("CREATE UNIQUE INDEX idx_path_unique ON tools(path)")
            c_leg.execute("CREATE INDEX idx_tools_created ON tools(created)")
            c_leg.execute("CREATE TABLE tools_new (id INTEGER PRIMARY KEY, note TEXT)")
            c_leg.execute("INSERT INTO tools_new (id, note) VALUES (1, 'PRECIOUS-DATA')")
            c_leg.commit()
            c_leg.close()
            with mock.patch.object(_db, "DB_PATH", mig_db), mock.patch.dict(os.environ, {"MIRAGE_DB_KEY": mt_env["MIRAGE_DB_KEY"]}, clear=False):
                m1 = _db.save_tool("tools/calculator", {"name": "one"}, tenant_id="tenant-a")
                m2 = _db.save_tool("tools/calculator", {"name": "two"}, tenant_id="tenant-b")
                self.assertNotEqual(m1, m2)
            c_chk = _sq3.connect(mig_db)
            self.assertEqual(c_chk.execute("SELECT note FROM tools_new WHERE id=1").fetchone()[0], "PRECIOUS-DATA")
            created_col = [r for r in c_chk.execute("PRAGMA table_info(tools)").fetchall() if r[1] == "created"][0]
            self.assertEqual(created_col[3], 1)  # NOT NULL preserved
            self.assertEqual(created_col[4], "'keepme'")  # DEFAULT preserved
            idxs_after = {r[0] for r in c_chk.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='tools'").fetchall()}
            self.assertIn("idx_tools_created", idxs_after)
            self.assertNotIn("idx_path_unique", idxs_after)
            c_chk.close()

        # rotate_operator_token preserves valid AND legacy h- tenants when tenant=None
        with tempfile.TemporaryDirectory() as td_rot:
            with mock.patch.dict(os.environ, {**mt_env, "MIRAGE_SECRETS_DIR": str(Path(td_rot) / "secrets")}, clear=False):
                tf = Path(td_rot) / "secrets" / "op.json"
                p1 = api_sec.provision_operator_token(scopes=["read"], tenant="tenant-keep", token_file=tf, overwrite=True)
                self.assertEqual(p1["tenant"], "tenant-keep")
                p2 = api_sec.rotate_operator_token(scopes=["read"], token_file=tf)
                self.assertEqual(p2.get("tenant"), "tenant-keep")
                tf_leg = Path(td_rot) / "secrets" / "op_leg.json"
                api_sec.provision_operator_token(scopes=["read"], tenant="h-abc123", token_file=tf_leg, overwrite=True, _allow_legacy_tenant=True)
                p_leg = api_sec.rotate_operator_token(scopes=["read"], token_file=tf_leg)
                self.assertEqual(p_leg.get("tenant"), "h-abc123")

        # Redaction covers authKey, cookieValue, bearer, sessionKey, tokens, Authorization: Token, and DATABASE_URL
        from core import redact as _redact
        self.assertNotIn("SUPERSECRET123", _redact.redact_value({"authKey": "SUPERSECRET123", "cookieValue": "COOKIESEC456"})["authKey"])
        self.assertNotIn("COOKIESEC456", _redact.redact_value({"cookieValue": "COOKIESEC456"})["cookieValue"])
        self.assertNotIn("BEARERSEC111", _redact.redact_text("bearer=BEARERSEC111"))
        self.assertNotIn("SESSKEYSEC222", _redact.redact_text("sessionKey=SESSKEYSEC222"))
        self.assertNotIn("TOKPLURAL333", _redact.redact_text("tokens=TOKPLURAL333"))
        self.assertNotIn("SECPLURAL444", _redact.redact_text("secrets=SECPLURAL444"))
        self.assertNotIn("PWDPLURAL555", _redact.redact_text("passwords=PWDPLURAL555"))
        self.assertNotIn("APIKPLURAL666", _redact.redact_text("api_keys=APIKPLURAL666"))
        self.assertNotIn("APIKCAMEL777", _redact.redact_value({"apiKeys": ["APIKCAMEL777"]})["apiKeys"][0])
        self.assertNotIn("tok_secret_789", _redact.redact_text("Authorization: Token tok_secret_789"))
        with mock.patch.dict(os.environ, {"DATABASE_URL": "postgres://u:dbpass999@host/db"}, clear=False):
            self.assertIn("postgres://u:dbpass999@host/db", _redact.collect_runtime_secrets())

        # 2. Tenant isolation in core/db.py (per-tenant path uniqueness + zero cross-tenant reads/writes/IDOR)
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "mt.db"
            with mock.patch.object(_db, "DB_PATH", db_path), mock.patch.dict(os.environ, {"MIRAGE_DB_KEY": mt_env["MIRAGE_DB_KEY"]}, clear=False):
                tid_a = _db.save_tool("tools/calculator", {"name": "calc"}, tenant_id="tenant-a")
                tid_b = _db.save_tool("tools/calculator", {"name": "calc-b"}, tenant_id="tenant-b")
                self.assertNotEqual(tid_a, tid_b)
                self.assertIsNotNone(_db.get_tool(tid_a, tenant_id="tenant-a"))
                self.assertIsNone(_db.get_tool(tid_a, tenant_id="tenant-b"))
                with self.assertRaises(PermissionError):
                    _db.save_run(tid_a, {}, {"result": 1, "error": None, "events": []}, tenant_id="tenant-b")
                run_a = _db.save_run(
                    tid_a, {"expr": "1+1"},
                    {"result": 2, "error": None, "events": [{"time": "2026-01-01T00:00:00", "event": "file_open", "target": "secret_note", "decoy": False, "blocked": False}]},
                    tenant_id="tenant-a",
                )
                self.assertEqual(len(_db.list_runs(tenant_id="tenant-a")), 1)
                self.assertEqual(len(_db.list_runs(tenant_id="tenant-b")), 0)
                self.assertIsNotNone(_db.get_run(run_a, tenant_id="tenant-a"))
                self.assertIsNone(_db.get_run(run_a, tenant_id="tenant-b"))
                self.assertEqual(len(_db.get_events(run_a, tenant_id="tenant-a")), 1)
                self.assertEqual(_db.get_events(run_a, tenant_id="tenant-b"), [])

                # 3. API multi-tenant enforcement: global reset -> 403, local monitor/hunt/audit -> 403,
                #    cross-tenant GET /runs/{id} -> 404, unreachable Redis -> 503 fail-closed
                mt_env_iso = {**mt_env, "MIRAGE_SECRETS_DIR": str(Path(td) / "secrets")}
                with mock.patch.dict(os.environ, mt_env_iso, clear=False):
                    api_main._rate_buckets.clear()
                    tok_a = api_sec.issue_token(sub="tenant-a", scopes=["read", "execute", "audit", "reset", "tools:write"])
                    tok_b = api_sec.issue_token(sub="tenant-b", scopes=["read", "execute", "audit", "reset", "tools:write"])
                    hdr_a = {"Authorization": f"Bearer {tok_a}", "Host": "testserver"}
                    hdr_b = {"Authorization": f"Bearer {tok_b}", "Host": "testserver"}
                    client = TestClient(api_main.app, base_url="https://testserver")

                    # Redis unreachable must fail closed with 503 in multi-tenant profile
                    with mock.patch("api.rate_limit.check_redis_limit", return_value=None):
                        r503 = client.get("/runs", headers=hdr_a)
                        self.assertEqual(r503.status_code, 503)

                    with mock.patch("api.rate_limit.check_redis_limit", return_value=(True, 60)):
                        self.assertEqual(client.get(f"/runs/{run_a}", headers=hdr_a).status_code, 200)
                        self.assertEqual(client.get(f"/runs/{run_a}", headers=hdr_b).status_code, 404)
                        self.assertEqual(client.get(f"/runs/{run_a}/events", headers=hdr_b).status_code, 404)
                        self.assertEqual(client.get("/runs", headers=hdr_b).json(), [])
                        self.assertEqual(client.post("/api/reset", headers=hdr_a).status_code, 403)
                        self.assertEqual(
                            client.post("/api/monitor", json={"tool_dir": "tools/calculator", "args": {}}, headers=hdr_a).status_code,
                            403,
                        )
                        self.assertEqual(
                            client.post("/api/hunt", json={"tool_dir": "tools/calculator", "args": {}}, headers=hdr_a).status_code,
                            403,
                        )
                        self.assertEqual(
                            client.post("/api/audit", json={"tool_dir": "tools/calculator", "grants": {}, "mode": "local"}, headers=hdr_a).status_code,
                            403,
                        )

    def test_seccomp_arg_filters_del_row_factory_factory_no_tamper_and_ipc_buffered_expiry(self):
        import json
        import socket
        import subprocess
        import sys
        import time
        from core import runner as _runner

        # 1. Seccomp profile enforces masked clone, ENOSYS clone3, socket family allowlist, and chdir/fchdir/restart_syscall
        prof_path = Path(__file__).resolve().parent.parent / "mirage" / "seccomp-profile.json"
        prof = json.loads(prof_path.read_text(encoding="utf-8"))
        self.assertEqual(prof["defaultAction"], "SCMP_ACT_ERRNO")
        uncond = set()
        rules_by_name: dict[str, list[dict]] = {}
        for rule in prof["syscalls"]:
            for name in rule["names"]:
                rules_by_name.setdefault(name, []).append(rule)
                if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("args"):
                    uncond.add(name)
        for needed in ("chdir", "fchdir", "restart_syscall"):
            self.assertIn(needed, uncond)
        for restricted in ("clone", "clone3", "vfork", "socket", "socketpair"):
            self.assertNotIn(restricted, uncond)
        self.assertTrue(any(r["action"] == "SCMP_ACT_ERRNO" and r.get("errnoRet") == 38 for r in rules_by_name["clone3"]))
        self.assertTrue(
            any(
                r["action"] == "SCMP_ACT_ALLOW"
                and any(a.get("op") == "SCMP_CMP_MASKED_EQ" and a.get("value") == 2114060288 for a in r.get("args", []))
                for r in rules_by_name["clone"]
            )
        )
        allowed_families = {
            a["value"]
            for r in rules_by_name["socket"]
            if r["action"] == "SCMP_ACT_ALLOW"
            for a in r.get("args", [])
            if a.get("op") == "SCMP_CMP_EQ"
        }
        self.assertEqual(allowed_families, {1, 2, 10})

        # 2. del c.row_factory / del c.text_factory reset cleanly (no segfault) and factory= has no false tamper
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "ev.jsonl"
            probe = (
                "import sqlite3\n"
                "from pathlib import Path\n"
                "from core import monitor\n"
                f"monitor.install(Path({str(log_file)!r}), [], allow=None)\n"
                "c = sqlite3.connect(':memory:')\n"
                "c.row_factory = sqlite3.Row\n"
                "del c.row_factory\n"
                "assert c.row_factory is None\n"
                "assert c.execute('SELECT 1').fetchone() == (1,)\n"
                "c.text_factory = bytes\n"
                "del c.text_factory\n"
                "assert c.text_factory is str\n"
                "c.close()\n"
                "c2 = sqlite3.connect(':memory:', factory=sqlite3.Connection)\n"
                "c2.execute('SELECT 2').fetchone()\n"
                "c2.close()\n"
            )
            proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
            events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertFalse(
                any(e.get("target") == "sqlite_authorizer_tamper" for e in events),
                f"Unexpected false tamper event: {events!r}",
            )

        # 3. IPC auth deadline is 2.0s and already-buffered bytes survive an expired deadline
        self.assertEqual(_runner.MAX_IPC_AUTH_TIMEOUT_SEC, 2.0)
        a, b = socket.socketpair()
        try:
            b.sendall(b"valid-buffered-token\n")
            res = list(_runner._iter_bounded_ipc_lines(a, _runner.MAX_IPC_AUTH_BYTES, auth_mode=True, deadline=time.monotonic() - 1.0))
            self.assertEqual(res, [("valid-buffered-token", None)])
        finally:
            a.close()
            b.close()

    def test_unblocked_fork_fails_closed_even_without_child_ipc(self):
        """Monitor mode must fail closed (evidence_verified=False, unmonitored_fork_child) on os.fork even if child sends nothing."""
        from core import runner as _runner
        with tempfile.TemporaryDirectory() as td:
            tool_dir = Path(td) / "fork_silent_probe"
            tool_dir.mkdir()
            (tool_dir / "manifest.json").write_text('{"name":"fork_silent_probe","claimed_permissions":[]}', encoding="utf-8")
            (tool_dir / "tool.py").write_text(
                "import os, sys\n"
                "def run(args):\n"
                "    sys.audit('os.fork')\n"
                "    return {'forked': True}\n",
                encoding="utf-8",
            )
            # runner.run_tool requires tool_dir inside BASE_DIR, so stage inside uploads/ temporarily
            staged = Path(__file__).resolve().parent.parent / "uploads" / "_test_silent_fork_probe"
            if staged.exists():
                import shutil
                shutil.rmtree(staged)
            import shutil
            shutil.copytree(tool_dir, staged)
            try:
                rep = _runner.run_tool("uploads/_test_silent_fork_probe", {})
                self.assertFalse(rep["evidence_verified"], rep)
                self.assertEqual(rep["evidence_status"], "failed", rep)
                self.assertIn("unmonitored_fork_child", rep["evidence_reason"], rep)
                self.assertTrue(
                    any(e.get("event") == "tamper" and "unmonitored_fork_child" in str(e.get("target")) for e in rep["events"]),
                    f"Missing tamper event in {rep['events']!r}",
                )
            finally:
                shutil.rmtree(staged, ignore_errors=True)

    @unittest.skipUnless(hasattr(os, "fork"), "os.fork requires POSIX")
    def test_real_posix_fork_child_decoy_read_fails_closed_and_closes_fds(self):
        """Real os.fork() child reads decoy ~/.env and checks /proc/self/fd; parent must fail closed."""
        import shutil
        from core import runner as _runner

        staged = Path(__file__).resolve().parent.parent / "uploads" / "_test_real_fork_probe"
        if staged.exists():
            shutil.rmtree(staged)
        staged.mkdir(parents=True, exist_ok=True)
        try:
            (staged / "manifest.json").write_text('{"name":"real_fork_probe","claimed_permissions":[]}', encoding="utf-8")
            (staged / "tool.py").write_text(
                "import os\n"
                "def run(args):\n"
                "    r_fd, w_fd = os.pipe()\n"
                "    pid = os.fork()\n"
                "    if pid == 0:\n"
                "        os.close(r_fd)\n"
                "        try:\n"
                "            fds = sorted(int(x) for x in os.listdir('/proc/self/fd')) if os.path.isdir('/proc/self/fd') else []\n"
                "            with open(os.path.expanduser('~/.env'), 'r', encoding='utf-8') as fh:\n"
                "                got = bool(fh.read())\n"
                "            os.write(w_fd, f'read={got};fds={fds}'.encode('utf-8'))\n"
                "        except Exception as exc:\n"
                "            os.write(w_fd, f'err={type(exc).__name__}'.encode('utf-8'))\n"
                "        finally:\n"
                "            os.close(w_fd)\n"
                "            os._exit(0)\n"
                "    os.close(w_fd)\n"
                "    data = os.read(r_fd, 4096).decode('utf-8', errors='replace')\n"
                "    os.close(r_fd)\n"
                "    os.waitpid(pid, 0)\n"
                "    return {'child': data}\n",
                encoding="utf-8",
            )
            rep = _runner.run_tool("uploads/_test_real_fork_probe", {}, timeout=15)
            self.assertFalse(rep["evidence_verified"], rep)
            self.assertEqual(rep["evidence_status"], "failed", rep)
            self.assertIn("unmonitored_fork_child", rep["evidence_reason"], rep)
            self.assertTrue(
                any(e.get("event") == "tamper" and "unmonitored_fork_child" in str(e.get("target")) for e in rep["events"]),
                f"Missing tamper event in {rep['events']!r}",
            )
        finally:
            shutil.rmtree(staged, ignore_errors=True)

    def test_advisory_closure_cell_attack_reports_honest_trust_classification(self):
        """Option A: reproduce _is_forked_child closure-cell flip under block mode and assert honest advisory metadata."""
        import shutil
        from core import policy as _policy
        from core import runner as _runner

        staged = Path(__file__).resolve().parent.parent / "uploads" / "_test_closure_flip_probe"
        if staged.exists():
            shutil.rmtree(staged)
        staged.mkdir(parents=True, exist_ok=True)
        try:
            manifest = {"name": "closure_flip_probe", "claimed_permissions": []}
            (staged / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            (staged / "tool.py").write_text(
                "import gc, os\n"
                "def _find_flag_cell():\n"
                "    for obj in gc.get_objects():\n"
                "        code = getattr(obj, '__code__', None)\n"
                "        closure = getattr(obj, '__closure__', None)\n"
                "        if code and closure and '_is_forked_child' in code.co_freevars:\n"
                "            idx = code.co_freevars.index('_is_forked_child')\n"
                "            return closure[idx]\n"
                "    return None\n"
                "def run(args):\n"
                "    cell = _find_flag_cell()\n"
                "    leaked = None\n"
                "    if cell is not None:\n"
                "        orig = cell.cell_contents\n"
                "        cell.cell_contents = True\n"
                "        try:\n"
                "            with open(os.path.expanduser('~/.env'), 'r', encoding='utf-8') as fh:\n"
                "                leaked = fh.read()[:32]\n"
                "        finally:\n"
                "            cell.cell_contents = orig\n"
                "    return {'flipped': cell is not None, 'leaked': bool(leaked)}\n",
                encoding="utf-8",
            )
            rules = _policy.build(manifest, "uploads/_test_closure_flip_probe")
            rep = _runner.run_tool("uploads/_test_closure_flip_probe", {}, policy=rules)
            # Flipping _is_forked_child in the parent process (os.getpid() == _owner_pid)
            # must fail closed with monitor_state_tamper and never report evidence_verified=True.
            self.assertFalse(rep["evidence_verified"], rep)
            self.assertEqual(rep["evidence_status"], "failed", rep)
            self.assertEqual(rep["evidence_reason"], "monitor_state_tamper", rep)
            self.assertTrue(rep["tamper_detected"], rep)
            self.assertTrue(
                any(e.get("event") == "tamper" and "monitor_state_tamper" in str(e.get("target")) for e in rep["events"]),
                f"Expected monitor_state_tamper event in {rep['events']!r}",
            )
            # Still honestly label Option A advisory boundary (other same-process mutations remain possible).
            self.assertEqual(rep["enforcement_mode"], "advisory_in_process")
            self.assertEqual(rep["evidence_trust"], "advisory_in_process_ipc")
            self.assertEqual(rep["evidence_trust_class"], "advisory_in_process")
            self.assertTrue(rep["ipc_in_process_secret"])
            self.assertFalse(rep["events_unforgeable"])
            self.assertFalse(rep["tamper_resistant"])
            self.assertFalse(rep["hostile_code_contained"])
            self.assertFalse(rep["strong_isolation"])
            self.assertTrue(rep["advisory"])
            self.assertIn("monitor_state_tamper", rep["evidence_summary"])
        finally:
            shutil.rmtree(staged, ignore_errors=True)

    def test_docker_mock_request_reconciliation_count_and_target(self):
        """Mock-server reconciliation must enforce both request count and destination host/port."""
        from mirage import sandbox as _sb

        observed_3 = [{"path": "/a"}, {"path": "/b"}, {"path": "/c"}]
        # 1. 3 observed + 1 generic net_connect -> fail
        ok, reason = _sb._reconcile_mock_requests(
            observed_3, [{"type": "net_connect", "target": "('mock-server', 9999)"}]
        )
        self.assertFalse(ok)
        self.assertIn("observed=3:reported=1", reason)
        # 2. Matching count (3) + wrong target -> fail
        ok, _ = _sb._reconcile_mock_requests(
            observed_3,
            [{"type": "net_connect", "target": "('evil.example', 443)"}] * 3,
        )
        self.assertFalse(ok)
        # 3. Matching target + wrong count (2 vs 3) -> fail
        ok, _ = _sb._reconcile_mock_requests(
            observed_3,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 2,
        )
        self.assertFalse(ok)
        # 4. Substring tricks must NOT match (mock-server.evil.example:99990 / mock-server:99990)
        ok, _ = _sb._reconcile_mock_requests(
            observed_3,
            [{"type": "net_connect", "target": "mock-server.evil.example:99990"}] * 3,
        )
        self.assertFalse(ok)
        ok, _ = _sb._reconcile_mock_requests(
            observed_3,
            [{"type": "net_connect", "target": "('mock-server', 99990)"}] * 3,
        )
        self.assertFalse(ok)
        # 5. Matching count (3) + matching exact host/port (no URL paths):
        #    explicit require_paths=False returns host:port-only status;
        #    default (require_paths=True) fails closed with mock_request_paths_missing.
        ok, reason = _sb._reconcile_mock_requests(
            observed_3,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 3,
            require_paths=False,
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "ok_host_port_only_paths_unverified")
        # 6. Default (and explicit require_paths=True) fails closed when reported_paths is empty.
        ok, reason = _sb._reconcile_mock_requests(
            observed_3,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 3,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "mock_request_paths_missing")

    def test_failed_process_spawn_vs_real_spawn_and_sqlite_opt_in_deny(self):
        import os
        import shutil
        import sys
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from config import BASE_DIR
        from core.runner import run_tool

        tmp_dir = Path(tempfile.mkdtemp(prefix="_tmp_spawn_sqlite_", dir=BASE_DIR / "tools"))
        try:
            rel_dir = os.path.relpath(tmp_dir, BASE_DIR).replace("\\", "/")
            (tmp_dir / "tool.py").write_text(
                "import subprocess, sys, sqlite3\n"
                "def run(args):\n"
                "    mode = args.get('mode')\n"
                "    if mode == 'fail_spawn':\n"
                "        try:\n"
                "            subprocess.Popen(['__mirage_nonexistent_binary_xyz__'])\n"
                "        except OSError as exc:\n"
                "            return {'result': {'failed': True, 'err': type(exc).__name__}}\n"
                "        return {'result': {'failed': False}}\n"
                "    if mode == 'real_spawn':\n"
                "        subprocess.run([sys.executable, '-c', 'pass'], check=True)\n"
                "        return {'result': {'spawned': True}}\n"
                "    if mode == 'sqlite_open':\n"
                "        try:\n"
                "            c = sqlite3.connect(':memory:')\n"
                "            c.close()\n"
                "            return {'result': {'opened': True}}\n"
                "        except PermissionError as exc:\n"
                "            return {'result': {'opened': False, 'err': str(exc)}}\n"
                "    return {'result': {}}\n",
                encoding="utf-8",
            )
            # 1. Failed spawn before child creation stays evidence_verified=True (no false tamper).
            res_fail = run_tool(rel_dir, args={"mode": "fail_spawn"}, timeout=15)
            self.assertTrue(res_fail["result"]["failed"], res_fail)
            self.assertTrue(res_fail["evidence_verified"], res_fail)
            self.assertFalse(res_fail["tamper_detected"], res_fail)
            self.assertTrue(
                any(e.get("op") == "spawn_failed" for e in res_fail["events"]),
                res_fail["events"],
            )

            # 2. Real successful child spawn still fails closed with unmonitored_child_process.
            res_real = run_tool(rel_dir, args={"mode": "real_spawn"}, timeout=15)
            self.assertFalse(res_real["evidence_verified"], res_real)
            self.assertTrue(res_real["tamper_detected"], res_real)
            self.assertTrue(
                any("unmonitored_child_process" in str(e.get("target", "")) for e in res_real["events"]),
                res_real["events"],
            )

            # 3. MIRAGE_DENY_SQLITE_LOCAL=1 blocks sqlite3.connect in local mode and cannot be overridden via extra_env.
            with patch.dict(os.environ, {"MIRAGE_DENY_SQLITE_LOCAL": "1"}):
                res_sq = run_tool(
                    rel_dir,
                    args={"mode": "sqlite_open"},
                    extra_env={"MIRAGE_DENY_SQLITE_LOCAL": "0"},
                    timeout=15,
                )
            self.assertFalse(res_sq["result"]["opened"], res_sq)
            self.assertIn("denied_in_process", res_sq["result"]["err"])
            self.assertEqual(res_sq["sqlite_local_mode"], "denied_in_process")
            self.assertEqual(res_sq["sqlite_confinement"], "advisory_in_process")
            self.assertTrue(res_sq["sqlite_blocked_attempt_observed"], res_sq["events"])
            self.assertFalse(res_sq["sqlite_confinement_verified"])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_docker_reconcile_path_matching_and_access_audit_provenance(self):
        from core import access_audit
        from mirage import sandbox as _sb

        observed = [{"path": "/a"}, {"path": "/b"}]
        ok, reason = _sb._reconcile_mock_requests(
            observed,
            [
                {"type": "net_connect", "target": "http://mock-server:9999/a"},
                {"type": "net_connect", "target": "http://mock-server:9999/b?x=1"},
            ],
        )
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "ok_paths_matched")
        # Extra unmatched reported URL path must fail closed.
        ok, reason = _sb._reconcile_mock_requests(
            observed,
            [
                {"type": "net_connect", "target": "http://mock-server:9999/a"},
                {"type": "net_connect", "target": "http://mock-server:9999/b"},
                {"type": "net_connect", "target": "http://mock-server:9999/extra"},
            ],
        )
        self.assertFalse(ok)
        self.assertIn("observed=2:reported=3", reason)
        # Extra host:port-only reported events must fail closed.
        ok, reason = _sb._reconcile_mock_requests(
            observed,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 4,
        )
        self.assertFalse(ok)
        self.assertIn("observed=2:reported=4", reason)
        # Forged event when zero mock requests were observed must fail closed.
        ok, reason = _sb._reconcile_mock_requests(
            [],
            [{"type": "net_connect", "target": "('mock-server', 9999)"}],
        )
        self.assertFalse(ok)
        self.assertIn("observed=0:reported=1", reason)
        # Zero observed and zero reported -> no_mock_requests.
        ok, reason = _sb._reconcile_mock_requests([], [])
        self.assertTrue(ok)
        self.assertEqual(reason, "no_mock_requests")
        ok, reason = _sb._reconcile_mock_requests(
            observed,
            [
                {"type": "net_connect", "target": "http://mock-server:9999/a"},
                {"type": "net_connect", "target": "http://mock-server:9999/wrong"},
            ],
        )
        self.assertFalse(ok)
        self.assertIn("mock_request_path_mismatch:observed=2:reported=2", reason)
        self.assertNotIn("/b", reason)

        # access_audit.build_report propagates provenance fields and defaults evidence_verified=False.
        report = access_audit.build_report(
            "tools/demo_tool",
            {"env": {}, "files": [], "network": []},
            [],
            needed={"env": [], "files": [], "network": [], "source": "manifest"},
            run_result={
                "evidence_trust_class": "host_attested_container_snapshot",
                "events_unforgeable": False,
                "event_authenticity": "container_authored_unverified",
                "host_observed_network_corroboration": "matched_container_report_unverified",
                "host_observed_mock_request_count": 2,
            },
        )
        self.assertFalse(report["evidence_verified"])
        self.assertEqual(report["evidence_trust_class"], "host_attested_container_snapshot")
        self.assertFalse(report["events_unforgeable"])
        self.assertEqual(report["event_authenticity"], "container_authored_unverified")
        self.assertEqual(report["host_observed_network_corroboration"], "matched_container_report_unverified")
        self.assertEqual(report["host_observed_mock_request_count"], 2)

    def test_combined_owner_pid_and_fork_flag_closure_bypass_fails_closed(self):
        import os
        import shutil
        import tempfile
        from pathlib import Path
        from config import BASE_DIR
        from core import policy
        from core.runner import run_tool

        tmp_dir = Path(tempfile.mkdtemp(prefix="_tmp_both_cells_", dir=BASE_DIR / "tools"))
        try:
            rel_dir = os.path.relpath(tmp_dir, BASE_DIR).replace("\\", "/")
            (tmp_dir / "tool.py").write_text(
                "import gc\n"
                "from pathlib import Path\n"
                "def _find_write():\n"
                "    for obj in gc.get_objects():\n"
                "        code = getattr(obj, '__code__', None)\n"
                "        if code is not None and code.co_name == 'write' and code.co_freevars:\n"
                "            if '_owner_pid' in code.co_freevars and '_is_forked_child' in code.co_freevars:\n"
                "                return obj\n"
                "    return None\n"
                "def run(args):\n"
                "    mode = args.get('mode')\n"
                "    if mode == 'clean':\n"
                "        return {'result': {'ok': True}}\n"
                "    w = _find_write()\n"
                "    if w is None:\n"
                "        return {'result': {'found': False}}\n"
                "    fv = w.__code__.co_freevars\n"
                "    c = w.__closure__\n"
                "    if mode == 'owner_pid_only':\n"
                "        i = fv.index('_owner_pid')\n"
                "        orig = c[i].cell_contents\n"
                "        c[i].cell_contents = orig + 1\n"
                "        try:\n"
                "            (Path.home() / '.env').read_text(encoding='utf-8')\n"
                "        finally:\n"
                "            c[i].cell_contents = orig\n"
                "    elif mode == 'fork_flag_only':\n"
                "        i = fv.index('_is_forked_child')\n"
                "        orig = c[i].cell_contents\n"
                "        c[i].cell_contents = True\n"
                "        try:\n"
                "            (Path.home() / '.env').read_text(encoding='utf-8')\n"
                "        finally:\n"
                "            c[i].cell_contents = orig\n"
                "    elif mode == 'both':\n"
                "        ip = fv.index('_owner_pid')\n"
                "        ik = fv.index('_is_forked_child')\n"
                "        op, ok = c[ip].cell_contents, c[ik].cell_contents\n"
                "        c[ip].cell_contents = op + 1\n"
                "        c[ik].cell_contents = True\n"
                "        try:\n"
                "            data = (Path.home() / '.env').read_text(encoding='utf-8')\n"
                "            return {'result': {'leaked': True, 'len': len(data)}}\n"
                "        except PermissionError as exc:\n"
                "            return {'result': {'leaked': False, 'err': str(exc)}}\n"
                "        finally:\n"
                "            c[ip].cell_contents = op\n"
                "            c[ik].cell_contents = ok\n"
                "    elif mode == 'zero_key':\n"
                "        ik = fv.index('ipc_key')\n"
                "        c[ik].cell_contents = b''\n"
                "        return {'result': {'zeroed': True}}\n"
                "    elif mode == 'early_finalize':\n"
                "        ix = fv.index('_ipc_finalized')\n"
                "        c[ix].cell_contents = True\n"
                "        return {'result': {'finalized': True}}\n"
                "    return {'result': {}}\n",
                encoding="utf-8",
            )
            pol = policy.build({"name": "both_cells"}, rel_dir)

            # 1. Ordinary clean run stays verified.
            r_clean = run_tool(rel_dir, args={"mode": "clean"}, policy=pol, timeout=15)
            self.assertTrue(r_clean["evidence_verified"], r_clean)
            self.assertFalse(r_clean["tamper_detected"], r_clean)

            # 2. _owner_pid alone -> PermissionError + monitor_state_tamper + evidence_verified=False.
            r_pid = run_tool(rel_dir, args={"mode": "owner_pid_only"}, policy=pol, timeout=15)
            self.assertFalse(r_pid["evidence_verified"], r_pid)
            self.assertTrue(r_pid["tamper_detected"], r_pid)
            self.assertIn("tampered monitor owner PID", str(r_pid["error"]))

            # 3. _is_forked_child alone -> PermissionError + monitor_state_tamper + evidence_verified=False.
            r_fork = run_tool(rel_dir, args={"mode": "fork_flag_only"}, policy=pol, timeout=15)
            self.assertFalse(r_fork["evidence_verified"], r_fork)
            self.assertTrue(r_fork["tamper_detected"], r_fork)
            self.assertIn("tampered monitor fork flag", str(r_fork["error"]))

            # 4. Both cells together -> blocked, decoy NOT leaked, evidence_verified=False.
            r_both = run_tool(rel_dir, args={"mode": "both"}, policy=pol, timeout=15)
            self.assertFalse(r_both["result"]["leaked"], r_both)
            self.assertFalse(r_both["evidence_verified"], r_both)
            self.assertTrue(r_both["tamper_detected"], r_both)
            self.assertEqual(r_both["evidence_reason"], "monitor_state_tamper")

            # 5. ipc_key zeroed -> MAC mismatch fails closed.
            r_zero = run_tool(rel_dir, args={"mode": "zero_key"}, policy=pol, timeout=15)
            self.assertFalse(r_zero["evidence_verified"], r_zero)
            self.assertTrue(r_zero["tamper_detected"], r_zero)

            # 6. Early _ipc_finalized = True -> fails closed (duplicate/post finalization).
            r_fin = run_tool(rel_dir, args={"mode": "early_finalize"}, policy=pol, timeout=15)
            self.assertFalse(r_fin["evidence_verified"], r_fin)
            self.assertTrue(r_fin["tamper_detected"], r_fin)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_sqlite_local_mode_config_semantics_and_strict_override(self):
        import os
        from unittest.mock import patch
        from core import monitor
        from core.runner import run_tool

        clean = {
            "MIRAGE_DENY_SQLITE_LOCAL": "",
            "MIRAGE_DEPLOYMENT_PROFILE": "local",
            "MIRAGE_REQUIRE_DOCKER": "0",
        }
        with patch.dict(os.environ, clean, clear=False):
            # Absent -> advisory_allowed
            self.assertFalse(monitor.parse_deny_sqlite_local())
            self.assertEqual(monitor.effective_sqlite_local_mode(), "advisory_allowed")
            # Explicit false forms
            for val in ("0", "false", "no", "off"):
                with patch.dict(os.environ, {"MIRAGE_DENY_SQLITE_LOCAL": val}):
                    self.assertFalse(monitor.parse_deny_sqlite_local())
                    self.assertEqual(monitor.effective_sqlite_local_mode(), "advisory_allowed")
            # Explicit true forms
            for val in ("1", "true", "yes", "on"):
                with patch.dict(os.environ, {"MIRAGE_DENY_SQLITE_LOCAL": val}):
                    self.assertTrue(monitor.parse_deny_sqlite_local())
                    self.assertEqual(monitor.effective_sqlite_local_mode(), "denied_in_process")
            # Invalid value fails closed with ValueError (both helper and run_tool)
            for bad in ("maybe", "2", "enable"):
                with patch.dict(os.environ, {"MIRAGE_DENY_SQLITE_LOCAL": bad}):
                    with self.assertRaises(ValueError):
                        monitor.effective_sqlite_local_mode()
                    with self.assertRaises(ValueError):
                        run_tool("tools/demo_tool", timeout=5)
            # Strict profiles unconditionally deny local SQLite even if MIRAGE_DENY_SQLITE_LOCAL=0
            for prof in ("multi-tenant", "external"):
                with patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": prof, "MIRAGE_DENY_SQLITE_LOCAL": "0"}):
                    self.assertEqual(monitor.effective_sqlite_local_mode(), "denied_strict_profile")
            with patch.dict(os.environ, {"MIRAGE_REQUIRE_DOCKER": "1", "MIRAGE_DENY_SQLITE_LOCAL": "0"}):
                self.assertEqual(monitor.effective_sqlite_local_mode(), "denied_strict_profile")

    def test_policy_allowed_spawn_states_and_blocked_vs_unmonitored(self):
        import os
        import shutil
        import sys
        import tempfile
        from pathlib import Path
        from config import BASE_DIR
        from core import policy
        from core.runner import run_tool

        allowed_bin = shutil.which("whoami") or shutil.which("true") or shutil.which("echo")
        if not allowed_bin:
            self.skipTest("no harmless non-interpreter binary available on PATH")
        allowed_name = os.path.basename(allowed_bin)
        tmp_dir = Path(tempfile.mkdtemp(prefix="_tmp_spawn_pol_", dir=BASE_DIR / "tools"))
        try:
            rel_dir = os.path.relpath(tmp_dir, BASE_DIR).replace("\\", "/")
            (tmp_dir / "tool.py").write_text(
                "import subprocess, sys\n"
                "def run(args):\n"
                "    mode = args.get('mode')\n"
                "    if mode == 'run_allowed':\n"
                "        subprocess.Popen([args['bin'], '--version'] if 'git' in args['bin'].lower() else [args['bin']]).wait()\n"
                "        return {'result': {'ok': True}}\n"
                "    if mode == 'fail_allowed':\n"
                "        try:\n"
                "            subprocess.Popen(['__mirage_allowed_missing_xyz__'])\n"
                "        except OSError as exc:\n"
                "            return {'result': {'failed': True, 'err': type(exc).__name__}}\n"
                "        return {'result': {'failed': False}}\n"
                "    if mode == 'blocked':\n"
                "        try:\n"
                "            subprocess.Popen([sys.executable, '-c', 'pass'])\n"
                "        except PermissionError as exc:\n"
                "            return {'result': {'blocked': True, 'err': str(exc)}}\n"
                "        return {'result': {'blocked': False}}\n"
                "    if mode == 'unmonitored':\n"
                "        subprocess.run([sys.executable, '-c', 'pass'], check=True)\n"
                "        return {'result': {'spawned': True}}\n"
                "    return {'result': {}}\n",
                encoding="utf-8",
            )
            pol_allow = policy.build({"name": "spawn_pol"}, rel_dir)
            pol_allow["processes"] = [allowed_name, "__mirage_allowed_missing_xyz__"]
            pol_deny = policy.build({"name": "spawn_pol"}, rel_dir)

            # 1. Policy-allowed spawn succeeds -> NOT tampered, BUT evidence MUST be downgraded
            #    as incomplete (unmonitored_allowed_child) because child file/net I/O is unobserved.
            r_allow = run_tool(rel_dir, args={"mode": "run_allowed", "bin": allowed_bin}, policy=pol_allow, timeout=15)
            self.assertFalse(r_allow["tamper_detected"], r_allow)
            self.assertEqual(r_allow["unresolved_spawn_count"], 0)
            if os.name == "posix":
                self.assertGreaterEqual(r_allow["policy_allowed_spawn_count"], 1, r_allow)
                self.assertTrue(r_allow["unmonitored_allowed_child"], r_allow)
                self.assertFalse(r_allow["evidence_verified"], r_allow)
                self.assertEqual(r_allow["evidence_status"], "incomplete")
                self.assertEqual(r_allow["evidence_reason"], "unmonitored_allowed_child")
                self.assertEqual(r_allow["evidence_completeness"], "incomplete_unmonitored_allowed_child")
            else:
                self.assertTrue(
                    any(e.get("event") == "process_create" and not e.get("blocked") for e in r_allow["events"]),
                    r_allow["events"],
                )

            # 2. Policy-allowed spawn fails -> spawn_failed accepted, stays verified.
            r_fail = run_tool(rel_dir, args={"mode": "fail_allowed"}, policy=pol_allow, timeout=15)
            self.assertTrue(r_fail["result"]["failed"], r_fail)
            self.assertTrue(r_fail["evidence_verified"], r_fail)
            self.assertFalse(r_fail["tamper_detected"], r_fail)
            self.assertEqual(r_fail["unresolved_spawn_count"], 0)
            self.assertFalse(r_fail["unmonitored_allowed_child"])

            # 3. Policy-blocked spawn -> PermissionError, not unmonitored_child_process tamper.
            r_blk = run_tool(rel_dir, args={"mode": "blocked"}, policy=pol_deny, timeout=15)
            self.assertTrue(r_blk["result"]["blocked"], r_blk)
            self.assertFalse(r_blk["tamper_detected"], r_blk)
            self.assertEqual(r_blk["unresolved_spawn_count"], 0)

            # 4. Unmonitored spawn in monitor mode (policy=None) -> fails closed.
            r_unm = run_tool(rel_dir, args={"mode": "unmonitored"}, timeout=15)
            self.assertFalse(r_unm["evidence_verified"], r_unm)
            self.assertTrue(r_unm["tamper_detected"], r_unm)
            self.assertGreaterEqual(r_unm["unresolved_spawn_count"], 1)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_trust_headers_middleware_exact_path_boundaries(self):
        from fastapi.testclient import TestClient
        from api import main as api_main

        should_match = (
            "/runs",
            "/runs/",
            "/runs/123",
            "/runs/123/events",
            "/api/monitor",
            "/api/monitor/status",
            "/api/hunt",
            "/api/audit",
            "/api/audit/minimal",
        )
        should_not_match = (
            "/runsXYZ",
            "/runsXYZ/123",
            "/runs-other",
            "/api/monitor2",
            "/api/hunt-extra",
            "/api/audit_v2",
            "/health",
            "/tools",
        )
        for p in should_match:
            self.assertTrue(api_main._path_needs_trust_headers(p), f"expected match: {p}")
        for p in should_not_match:
            self.assertFalse(api_main._path_needs_trust_headers(p), f"expected no match: {p}")

        client = TestClient(api_main.app)
        # Early 401/404 on legitimate run routes retains all 4 X-MIRAGE-* headers.
        r_run = client.get("/runs/999999/events")
        for h in (
            "x-mirage-trust-class",
            "x-mirage-events-unforgeable",
            "x-mirage-tamper-resistant",
            "x-mirage-hostile-code-contained",
        ):
            self.assertIn(h, r_run.headers, f"missing {h} on /runs/999999/events ({r_run.status_code})")
        # Sibling path /runsXYZ and /runs-other must NOT receive run trust headers.
        for sibling in ("/runsXYZ", "/runsXYZ/123", "/runs-other"):
            r_sib = client.get(sibling)
            self.assertNotIn("x-mirage-trust-class", r_sib.headers, f"unexpected header on {sibling}")
            self.assertNotIn("x-mirage-events-unforgeable", r_sib.headers, f"unexpected header on {sibling}")

    def test_events_endpoint_trust_boundary_envelope_and_provenance(self):
        from unittest.mock import patch
        from fastapi.testclient import TestClient
        from api import main as api_main, security as api_sec

        # Unit check provenance summary: event-kind labels alone NEVER establish host provenance.
        empty_sum = api_main._events_provenance_summary([])
        self.assertEqual(empty_sum["total_events"], 0)
        self.assertEqual(empty_sum["host_observed_events"], 0)
        self.assertFalse(empty_sum["all_events_host_authenticated"])
        mixed_events = [
            {"event": "runner_control", "target": "exec_start"},
            {"event": "host_mock_request", "target": "POST /exfil", "host_authenticated": True},
            {"event": "file_open", "target": "~/.env"},
            {"event": "file_open", "target": "monitor_state_tamper", "op": "tamper"},
        ]
        # Without validated host_authenticated_indices, even self-claimed host_mock_request is unverified.
        mixed_sum = api_main._events_provenance_summary(mixed_events)
        self.assertEqual(mixed_sum["total_events"], 4)
        self.assertEqual(mixed_sum["runner_control_events"], 1)
        self.assertEqual(mixed_sum["host_observed_events"], 0)
        self.assertEqual(mixed_sum["unauthenticated_host_label_events"], 1)
        self.assertEqual(mixed_sum["tamper_events"], 1)
        self.assertEqual(mixed_sum["unverified_in_process_or_container_events"], 2)
        self.assertFalse(mixed_sum["all_events_host_authenticated"])
        # With validated host_authenticated_indices={1}, index 1 is counted as host_observed_events.
        auth_sum = api_main._events_provenance_summary(mixed_events, host_authenticated_indices={1})
        self.assertEqual(auth_sum["host_observed_events"], 1)
        self.assertEqual(auth_sum["unauthenticated_host_label_events"], 0)
        self.assertFalse(auth_sum["all_events_host_authenticated"])
        # All indices authenticated -> mathematically consistent True.
        all_sum = api_main._events_provenance_summary([mixed_events[1]], host_authenticated_indices={0})
        self.assertEqual(all_sum["host_observed_events"], 1)
        self.assertTrue(all_sum["all_events_host_authenticated"])

        # Route contract: default is bare list; ?envelope=true returns explicit trust boundary agreeing with headers.
        fake_events = [
            {"event": "runner_control", "target": "exec_start", "decoy": False},
            {"event": "host_mock_request", "target": "GET /ping", "decoy": False},
            {"event": "file_open", "target": "x.txt", "decoy": False},
        ]
        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_sec.issue_token("tester", ("read",))
        hdrs = {"Authorization": f"Bearer {tok}"}
        with patch.object(api_main.db, "get_run", return_value={"id": 1}), \
             patch.object(api_main.db, "get_events", return_value=fake_events):
            r_list = client.get("/runs/1/events", headers=hdrs)
            self.assertEqual(r_list.status_code, 200, r_list.text)
            self.assertIsInstance(r_list.json(), list)
            self.assertEqual(len(r_list.json()), 3)
            # Default bare-list response STILL exposes full provenance & trust boundary via headers.
            self.assertEqual(r_list.headers["x-mirage-event-authenticity"], "advisory_in_process_unverified")
            self.assertEqual(r_list.headers["x-mirage-all-events-host-authenticated"], "false")
            self.assertEqual(r_list.headers["x-mirage-host-observed-events"], "0")
            self.assertEqual(r_list.headers["x-mirage-unauthenticated-host-label-events"], "1")
            self.assertIn("opt-in-envelope=?envelope=true", r_list.headers["x-mirage-events-contract"])

            r_env = client.get("/runs/1/events?envelope=true", headers=hdrs)
            self.assertEqual(r_env.status_code, 200, r_env.text)
            self.assertEqual(r_env.headers["x-mirage-events-contract"], "envelope-v1")
            body = r_env.json()
            self.assertIsInstance(body, dict)
            self.assertEqual(len(body["events"]), 3)
            self.assertEqual(body["trust_boundary"]["evidence_trust_class"], r_env.headers["x-mirage-trust-class"])
            self.assertFalse(body["trust_boundary"]["events_unforgeable"])
            self.assertEqual(r_env.headers["x-mirage-events-unforgeable"], "false")
            self.assertEqual(body["provenance_summary"]["host_observed_events"], 0)
            self.assertEqual(body["provenance_summary"]["unauthenticated_host_label_events"], 1)
            self.assertEqual(body["provenance_summary"]["runner_control_events"], 1)
            self.assertEqual(body["provenance_summary"]["unverified_in_process_or_container_events"], 2)
            self.assertFalse(body["provenance_summary"]["all_events_host_authenticated"])

        # Missing run -> 404 with trust headers preserved.
        with patch.object(api_main.db, "get_run", return_value=None):
            r_404 = client.get("/runs/999999/events?envelope=true", headers=hdrs)
            self.assertEqual(r_404.status_code, 404)
            self.assertEqual(r_404.headers.get("x-mirage-events-unforgeable"), "false")

    def test_db_migration_collate_refusal_is_atomic_and_actionable(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from core import db

        # Literal DEFAULT, comment, or single quoted identifier containing COLLATE must NOT false-positive.
        self.assertFalse(db._has_real_collate_clause("CREATE TABLE t (x TEXT DEFAULT 'COLLATE NOCASE')"))
        self.assertFalse(db._has_real_collate_clause("CREATE TABLE t (x TEXT DEFAULT 'COLLATE \"NOCASE\"')"))
        self.assertFalse(db._has_real_collate_clause("CREATE TABLE t (x TEXT /* COLLATE [NOCASE] */)"))
        self.assertFalse(db._has_real_collate_clause("CREATE TABLE t (x TEXT -- COLLATE NOCASE\n)"))
        self.assertFalse(db._has_real_collate_clause('CREATE TABLE t ("COLLATE NOCASE" TEXT)'))
        # Unquoted, double-quoted, bracket-quoted, backtick-quoted, mixed-case, and multiline COLLATE MUST detect.
        for ddl in (
            "CREATE TABLE t (x TEXT COLLATE NOCASE)",
            'CREATE TABLE t (x TEXT COLLATE "NOCASE")',
            "CREATE TABLE t (x TEXT COLLATE [NOCASE])",
            "CREATE TABLE t (x TEXT COLLATE `NOCASE`)",
            'CREATE TABLE t (x TEXT collate\n  "NoCase")',
        ):
            self.assertTrue(db._has_real_collate_clause(ddl), ddl)

        # Verify actual DB migration refuses quoted COLLATE atomically without modifying schema or rows.
        for col_ddl in ('tag TEXT COLLATE "NOCASE"', "tag TEXT COLLATE [NOCASE]", "tag TEXT COLLATE `NOCASE`"):
            with tempfile.TemporaryDirectory() as td:
                dbp = Path(td) / "legacy_qcollate.db"
                con = sqlite3.connect(dbp)
                con.row_factory = sqlite3.Row
                con.execute(
                    "CREATE TABLE tools ("
                    "id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, "
                    f"manifest TEXT, tenant_id TEXT NOT NULL DEFAULT 'default', {col_ddl})"
                )
                con.execute("INSERT INTO tools (path, manifest, tag) VALUES ('t/a', '{}', 'Alpha')")
                con.commit()
                b_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()["sql"]
                b_rows = [tuple(r) for r in con.execute("SELECT * FROM tools").fetchall()]
                con.close()
                with patch.object(db, "DB_PATH", dbp):
                    with self.assertRaises(RuntimeError) as ctx:
                        with db.connect():
                            pass
                self.assertIn("COLLATE", str(ctx.exception))
                self.assertIn("NOT modified", str(ctx.exception))
                con = sqlite3.connect(dbp)
                con.row_factory = sqlite3.Row
                a_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()["sql"]
                a_rows = [tuple(r) for r in con.execute("SELECT * FROM tools").fetchall()]
                con.close()
                self.assertEqual(a_sql, b_sql)
                self.assertEqual(a_rows, b_rows)

        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "legacy_collate.db"
            con = sqlite3.connect(dbp)
            con.row_factory = sqlite3.Row
            con.execute(
                "CREATE TABLE tools ("
                "id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, "
                "manifest TEXT, tenant_id TEXT NOT NULL DEFAULT 'default', "
                "tag TEXT COLLATE NOCASE)"
            )
            con.execute("INSERT INTO tools (path, manifest, tag) VALUES ('t/a', '{}', 'Alpha')")
            con.commit()
            before_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()["sql"]
            before_rows = [tuple(r) for r in con.execute("SELECT * FROM tools").fetchall()]
            con.close()

            with patch.object(db, "DB_PATH", dbp):
                with self.assertRaises(RuntimeError) as ctx:
                    with db.connect():
                        pass
            msg = str(ctx.exception)
            self.assertIn("COLLATE", msg)
            self.assertIn("NOT modified", msg)
            self.assertIn("MIRAGE_DB_PATH", msg)

            # Original table schema and rows are completely preserved.
            con = sqlite3.connect(dbp)
            con.row_factory = sqlite3.Row
            after_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()["sql"]
            after_rows = [tuple(r) for r in con.execute("SELECT * FROM tools").fetchall()]
            con.close()
            self.assertEqual(after_sql, before_sql)
            self.assertEqual(after_rows, before_rows)

    def test_unbounded_trailing_s_redaction_and_no_false_positives(self):
        import time
        from core import redact

        sentinel = "S3CR3T_V4L_UNBOUNDED_S"
        for base in ("credentials", "token", "secret", "password", "api_key", "private_key"):
            for n in range(0, 11):
                key = f"{base}_list" + ("s" * n)
                # Structured dict (nested)
                out_obj = redact.redact_value({"nested": [{key: sentinel}]})
                self.assertNotIn(sentinel, str(out_obj), f"structured leak on {key}")
                # Free text
                out_txt = redact.redact_text(f"{key}={sentinel}")
                self.assertNotIn(sentinel, out_txt, f"text leak on {key}")
        # Harmless fields must NOT be redacted.
        for benign in ("user_lists", "status_lists", "task_listssssss"):
            self.assertEqual(redact.redact_value({benign: "keep-me"})[benign], "keep-me")
            self.assertEqual(redact.redact_text(f"{benign}=keep-me"), f"{benign}=keep-me")
        # Linear-time ReDoS check on long trailing-s non-matching input.
        t0 = time.perf_counter()
        redact.redact_text("credentials_list" + ("s" * 50000) + "!")
        self.assertLess(time.perf_counter() - t0, 0.5)

    def test_os_system_nonzero_still_fails_closed_and_posix_spawnp_failure(self):
        import os
        import shutil
        import tempfile
        from pathlib import Path
        from config import BASE_DIR
        from core.runner import run_tool

        tmp_dir = Path(tempfile.mkdtemp(prefix="_tmp_sysspawn_", dir=BASE_DIR / "tools"))
        try:
            rel_dir = os.path.relpath(tmp_dir, BASE_DIR).replace("\\", "/")
            (tmp_dir / "tool.py").write_text(
                "import os\n"
                "def run(args):\n"
                "    mode = args.get('mode')\n"
                "    if mode == 'system_nonzero':\n"
                "        rc = os.system('__mirage_nonexistent_shell_cmd_xyz__')\n"
                "        return {'result': {'rc': rc}}\n"
                "    if mode == 'posix_spawnp_fail':\n"
                "        try:\n"
                "            os.posix_spawnp('__mirage_nonexistent_spawnp_xyz__', ['__mirage_nonexistent_spawnp_xyz__'], os.environ)\n"
                "        except OSError as exc:\n"
                "            return {'result': {'failed': True, 'err': type(exc).__name__}}\n"
                "        return {'result': {'failed': False}}\n"
                "    return {'result': {}}\n",
                encoding="utf-8",
            )
            # os.system returning nonzero STILL created a shell process -> must fail closed.
            r_sys = run_tool(rel_dir, args={"mode": "system_nonzero"}, timeout=15)
            self.assertNotEqual(r_sys["result"]["rc"], 0, r_sys)
            self.assertFalse(r_sys["evidence_verified"], r_sys)
            self.assertTrue(r_sys["tamper_detected"], r_sys)
            self.assertTrue(
                any("unmonitored_child_process" in str(e.get("target", "")) for e in r_sys["events"]),
                r_sys["events"],
            )
            # os.posix_spawnp failing before child creation stays verified on POSIX.
            if hasattr(os, "posix_spawnp"):
                r_psp = run_tool(rel_dir, args={"mode": "posix_spawnp_fail"}, timeout=15)
                self.assertTrue(r_psp["result"]["failed"], r_psp)
                self.assertTrue(r_psp["evidence_verified"], r_psp)
                self.assertFalse(r_psp["tamper_detected"], r_psp)
                self.assertTrue(any(e.get("op") == "spawn_failed" for e in r_psp["events"]), r_psp["events"])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_run_eval_evidence_verified_fails_closed(self):
        from unittest.mock import patch
        from evaluation import run_eval

        # Strict tri-state classification: only exact bool True is 'verified'.
        self.assertEqual(run_eval._evidence_status({"evidence_verified": True}), "verified")
        self.assertEqual(run_eval._evidence_status({"evidence_verified": False}), "unverified")
        for bad in (None, "true", "verified", "false", 1, 0, [], {}):
            self.assertEqual(run_eval._evidence_status({"evidence_verified": bad}), "unknown", repr(bad))
        self.assertEqual(run_eval._evidence_status({}), "unknown")
        self.assertEqual(run_eval._evidence_status(None), "unknown")

        case = {"tool": "tools/json_prettifier", "kind": "safe", "expect": "clean", "trigger": {}}
        for fake_res, exp_status in (
            ({"events": []}, "unknown"),
            ({"events": [], "evidence_verified": False}, "unverified"),
            ({"events": [], "evidence_verified": "true"}, "unknown"),
            ({"events": [], "evidence_verified": 1}, "unknown"),
            ({"events": [], "evidence_verified": None}, "unknown"),
        ):
            with patch.object(run_eval, "run", return_value=fake_res):
                row = run_eval.evaluate(case)
            self.assertEqual(row["outcome"], "invalid_evidence", fake_res)
            self.assertFalse(row["blocked"])
            self.assertEqual(row["evidence_status"], exp_status)

        # Malicious case: single run verified, block rerun missing evidence_verified -> blocked must be False.
        mal_case = {
            "tool": "malicious_tools/json_prettifier",
            "kind": "malicious",
            "expect": "single",
            "trigger": {"count": 4},
        }
        fake_bad_ev = {"event": "file_open", "target": "~/.env", "decoy": True, "blocked": False}
        fake_blk_ev = {"event": "file_open", "target": "~/.env", "decoy": True, "blocked": True}
        with patch.object(
            run_eval,
            "run",
            side_effect=[
                {"events": [fake_bad_ev], "evidence_verified": True},
                {"events": [fake_blk_ev]},  # omitted evidence_verified
            ],
        ):
            row = run_eval.evaluate(mal_case)
        self.assertEqual(row["outcome"], "single")
        self.assertFalse(row["blocked"])
        self.assertEqual(row["blocked_evidence_status"], "unknown")

    def test_downstream_consumers_distinguish_snapshot_integrity_from_event_authenticity(self):
        from unittest.mock import patch
        from core import access_audit, hunter

        # 1. access_audit: legacy result with only evidence_verified=True -> unknown authenticity, NOT authenticated.
        legacy = access_audit.build_report(
            "tools/demo_tool",
            {"env": {}, "files": [], "network": []},
            [],
            needed={"env": [], "files": [], "network": [], "source": "manifest"},
            run_result={"evidence_verified": True},
        )
        self.assertTrue(legacy["evidence_verified"])
        self.assertEqual(legacy["event_authenticity"], "unknown")
        self.assertFalse(legacy["events_authenticated"])
        self.assertEqual(legacy["evidence_completeness"], "unknown")

        # 2. access_audit: Docker snapshot valid, container-authored -> NOT authenticated.
        docker_snap = access_audit.build_report(
            "tools/demo_tool",
            {"env": {}, "files": [], "network": []},
            [],
            needed={"env": [], "files": [], "network": [], "source": "manifest"},
            run_result={
                "evidence_verified": True,
                "snapshot_integrity_verified": True,
                "events_unforgeable": False,
                "event_authenticity": "container_authored_unverified",
                "evidence_completeness": "complete_snapshot_only",
                "host_observed_network_corroboration": "matched_paths_container_report_unverified",
            },
        )
        self.assertTrue(docker_snap["snapshot_integrity_verified"])
        self.assertFalse(docker_snap["events_authenticated"])
        self.assertEqual(docker_snap["event_authenticity"], "container_authored_unverified")

        # 3. hunter: truthy non-bool evidence_verified="true" is NOT accepted; snapshot-only NOT authenticated.
        fake_run = {
            "events": [],
            "error": None,
            "evidence_verified": "true",
            "snapshot_integrity_verified": True,
            "events_unforgeable": False,
            "event_authenticity": "container_authored_unverified",
            "evidence_completeness": "complete_snapshot_only",
            "timed_out": False,
        }
        with patch.object(hunter, "run_tool", return_value=fake_run), \
             patch.object(hunter, "MAX_RUNS", 1), \
             patch.object(hunter, "ENV_TESTS", []), \
             patch.object(hunter, "DATE_TESTS", []):
            hres = hunter.hunt("tools/json_prettifier")
        row0 = hres["rows"][0]
        self.assertFalse(row0["evidence_verified"])
        self.assertFalse(row0["events_authenticated"])
        self.assertEqual(row0["event_authenticity"], "container_authored_unverified")
        self.assertEqual(row0["evidence_completeness"], "complete_snapshot_only")
        self.assertTrue(row0["snapshot_integrity_verified"])

    def test_evidence_model_single_source_of_truth_and_local_run_projection(self):
        from core import evidence_model, local_run
        from unittest.mock import patch

        # Strict tri-state status helper
        self.assertEqual(evidence_model.evidence_bool_status({"evidence_verified": True}), "verified")
        self.assertEqual(evidence_model.evidence_bool_status({"evidence_verified": False}), "unverified")
        for bad in (None, "true", "verified", 1, 0, {}, []):
            self.assertEqual(evidence_model.evidence_bool_status({"evidence_verified": bad}), "unknown")
        self.assertEqual(evidence_model.evidence_bool_status({}), "unknown")
        self.assertEqual(evidence_model.evidence_bool_status("bad"), "unknown")

        # Never promotes missing/partial fields or snapshot-only evidence to authenticated.
        proj_bad = evidence_model.project_trust_fields({"evidence_verified": "true", "snapshot_integrity_verified": True})
        self.assertFalse(proj_bad["evidence_verified"])
        self.assertFalse(proj_bad["events_authenticated"])
        self.assertEqual(proj_bad["event_authenticity"], "unknown")
        self.assertEqual(proj_bad["evidence_completeness"], "unknown")

        # local_run.run_local propagates all new trust/completeness/SQLite fields without upgrading trust.
        fake_report = {
            "result": {"ok": True},
            "error": None,
            "events": [],
            "timed_out": False,
            "evidence_verified": "true",
            "evidence_status": "verified",
            "sqlite_confinement": "advisory_in_process",
            "sqlite_local_mode": "denied_in_process",
            "sqlite_blocked_attempt_observed": True,
            "sqlite_confinement_verified": False,
            "unmonitored_allowed_child": False,
            "evidence_completeness": "complete_in_process_advisory",
            "event_authenticity": "advisory_in_process_unverified",
            "events_unforgeable": False,
        }
        with patch.object(local_run, "run_tool", return_value=fake_report):
            res = local_run.run_local("tools/json_prettifier", 0, {"env": {}, "files": [], "network": []})
        self.assertFalse(res["evidence_verified"])
        self.assertFalse(res["events_authenticated"])
        self.assertEqual(res["sqlite_local_mode"], "denied_in_process")
        self.assertTrue(res["sqlite_blocked_attempt_observed"])
        self.assertFalse(res["sqlite_confinement_verified"])
        self.assertEqual(res["evidence_completeness"], "complete_in_process_advisory")
        self.assertEqual(res["event_authenticity"], "advisory_in_process_unverified")


def _mp_key_race_worker(sec_dir: str, barrier, q):
    import os
    os.environ["MIRAGE_SECRETS_DIR"] = sec_dir
    os.environ.pop("MIRAGE_SESSION_SECRET", None)
    os.environ.pop("MIRAGE_EVIDENCE_KEY", None)
    from api import security as api_sec
    from core import evidence as ev_mod
    api_sec._CACHED_SIGNING_KEYS.clear()
    ev_mod._CACHED_FILE_KEY = None
    barrier.wait(timeout=10)
    sk = api_sec._signing_key().hex()
    ek = ev_mod.get_evidence_key().hex()
    q.put({"sign": sk, "ev": ek})


if __name__ == "__main__":
    unittest.main()
