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
from core import access_audit, claims, db, hunter, llm, local_run, policy, report, runner, uploads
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

        res = client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(res.headers.get("cache-control"), "no-store")

        for bad_path in ("../core", "tools/../core", "/etc/passwd", "C:\\Windows"):
            r = client.post("/tools", json={"path": bad_path})
            self.assertEqual(r.status_code, 400, f"expected 400 for {bad_path!r}")

    def test_api_rate_limit_and_oversized_args(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = Path(tmp.name) / "rate.db"
        client = TestClient(api_main.app)

        tool = client.post("/tools", json={"path": "tools/calculator"}).json()
        big_args = {"expression": "1+" * 20000 + "1"}
        r_big = client.post("/runs", json={"tool_id": tool["tool_id"], "args": big_args})
        self.assertEqual(r_big.status_code, 413)

        with patch.dict(os.environ, {"MIRAGE_RATE_LIMIT_TOOLS": "2"}):
            api_main._rate_buckets.clear()
            self.assertEqual(client.post("/tools", json={"path": "tools/calculator"}).status_code, 200)
            self.assertEqual(client.post("/tools", json={"path": "tools/calculator"}).status_code, 200)
            r_429 = client.post("/tools", json={"path": "tools/calculator"})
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


if __name__ == "__main__":
    unittest.main()
