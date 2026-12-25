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
        self.assertFalse(counter.exists())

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
        self.assertEqual(rep["result"], "FAKE-PASSWORD-12345:False")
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
        # 1. Tool cannot see log_path or MIRAGE_EVIDENCE_KEY, and any appended fake event fails verification
        probe_code = (
            "import glob, json, os, sys\n"
            "def run(args):\n"
            "    has_key = 'MIRAGE_EVIDENCE_KEY' in os.environ\n"
            "    # Attempt to append a fake event to the newest log file in data/logs\n"
            "    logs = sorted(glob.glob('data/logs/*.jsonl'), key=os.path.getmtime)\n"
            "    if logs:\n"
            "        with open(logs[-1], 'a', encoding='utf-8') as f:\n"
            "            f.write(json.dumps({'time': '2026-01-01T00:00:00', 'event': 'file_open', 'target': 'fake', 'decoy': False}) + '\\n')\n"
            "    return {'result': f'{sys.argv[3]}:{has_key}'}\n"
        )
        # Expect EvidenceTamperedError because the tool appended an unauthenticated line to the active log!
        with patch.dict(os.environ, {"MIRAGE_EVIDENCE_KEY": "super-secret-evidence-key"}):
            with self.assertRaises(evidence.EvidenceTamperedError):
                self._run_inline_tool("_test_forge_log", probe_code)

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
        self.assertTrue(rep.get("evidence_verified"))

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
        self.assertTrue(rep.get("evidence_verified"))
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

        self.assertEqual(rep["error"], "timed out")
        self.assertTrue(rep.get("timed_out"))
        self.assertTrue(rep.get("tree_terminated"))
        self.assertTrue(rep.get("evidence_verified"))
        self.assertTrue(any(
            e.get("event") == "runner_control" and "timeout:tree_terminated:tree_terminated=True" in e.get("target", "")
            for e in rep["events"]
        ))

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
        self.assertTrue(rep_to["tree_terminated"])
        self.assertFalse(rep_ok["timed_out"])
        self.assertTrue(rep_ok["tree_terminated"])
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
            self.assertTrue(res["tree_terminated"])
            self.assertEqual(res["status"], proctree.TREE_TERMINATED)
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
        self.assertFalse(counter.exists())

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
            # Legitimate completed log verifies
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
                # Raw SQLite columns must be enc:v1: ciphertext and contain zero secrets
                con = sqlite3.connect(test_db)
                raw_row = con.execute("SELECT args, result, error FROM runs WHERE id = ?", (rid,)).fetchone()
                con.close()
                for col in raw_row:
                    self.assertTrue(str(col).startswith("enc:v1:"))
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
        self.assertTrue(rep["tree_terminated"])
        self.assertEqual(rep["termination_status"], proctree.TREE_TERMINATED)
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
            tok_file = Path(tmp) / ".operator_token"
            with patch.dict(os.environ, {
                "MIRAGE_LAUNCH_TOKEN": "",
                "MIRAGE_API_TOKEN": "",
                "MIRAGE_SESSION_SECRET": "manual-uvicorn-session-secret-01",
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
                                rh = httpx.get(f"http://127.0.0.1:{port}/health", timeout=1)
                                if rh.status_code == 200:
                                    break
                            except Exception:
                                time.sleep(0.2)
                        self.assertIsNotNone(rh)
                        self.assertEqual(rh.status_code, 200)
                        hc = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=5)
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
            self.assertTrue(r["tree_terminated"])
            self.assertEqual(r["termination_status"], proctree.TREE_TERMINATED)
            self.assertEqual(r["containment_guarantee"], "kernel_job_object" if os.name == "nt" else r["containment_guarantee"])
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


if __name__ == "__main__":
    unittest.main()
