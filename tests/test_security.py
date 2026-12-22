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
        client = TestClient(api_main.app)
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
        client = TestClient(api_main.app)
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
        client = TestClient(api_main.app)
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
        client = TestClient(api_main.app)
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
        client = TestClient(api_main.app)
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
        client = TestClient(api_main.app)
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
        client = TestClient(api_main.app)
        # 1. GET / sets HttpOnly + SameSite=Strict session cookie
        home = client.get("/")
        self.assertEqual(home.status_code, 200)
        set_cookie = home.headers.get("set-cookie", "")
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
        self.assertEqual(client.post("/api/reset", json={}).status_code, 403)
        # Invalid CSRF token -> 403
        self.assertEqual(client.post("/api/reset", json={}, headers={"X-CSRF-Token": "0.bad.sig"}).status_code, 403)
        # Token bound to a different session -> 403
        other_csrf = api_security.issue_csrf_token("different-session-id-12345")
        self.assertEqual(client.post("/api/reset", json={}, headers={"X-CSRF-Token": other_csrf}).status_code, 403)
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
        ok = client.post("/api/reset", json={}, headers={"X-CSRF-Token": csrf, "Origin": "http://testserver"})
        self.assertEqual(ok.status_code, 200)
        self.assertFalse(counter.exists())

    def test_narrow_tool_allowlist_and_direct_backend_checks(self):
        client = TestClient(api_main.app)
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
        w.close()

        # Legitimate verification works (including simulated restart with same key)
        verified = evidence.verify_log(log_a, expected_exec_id="exec-A", key=key)
        self.assertEqual(len(verified), 4)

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
        cw.close()
        self.assertEqual(errs, [])
        conc_events = evidence.verify_log(conc_log, expected_exec_id="exec-C", key=key)
        self.assertEqual(len(conc_events), 100)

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
            e.get("event") == "runner_control" and "timeout:tree_terminated=True" in e.get("target", "")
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
            clean, rem = tree.terminate()
            self.assertTrue(clean)
            self.assertEqual(rem, 0)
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
        client = TestClient(api_main.app)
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

        client = TestClient(api_main.app)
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


if __name__ == "__main__":
    unittest.main()
