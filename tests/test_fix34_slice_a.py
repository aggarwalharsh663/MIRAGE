"""Regression tests for the 34a8b2b slice-A fixes (dashboard gate, native-load
evidence downgrade, closure-flip labelling, and safe mediums)."""
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from config import BASE_DIR
from core import access_audit, evidence_model, local_run, policy, redact, runner
from core.runner import run_tool


class SliceABase(unittest.TestCase):
    def setUp(self):
        os.environ["MIRAGE_ALLOW_LOCAL_UNTRUSTED"] = "1"

    def tool(self, name, code):
        folder = BASE_DIR / "uploads" / name
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        (folder / "tool.py").write_text(code, encoding="utf-8")
        (folder / "manifest.json").write_text(
            json.dumps({"name": name, "claimed_permissions": []}), encoding="utf-8")
        return f"uploads/{name}"

    def pol(self, tool_dir):
        return policy.build({"name": "x", "claimed_permissions": []}, tool_dir)


class DashboardGateTest(unittest.TestCase):
    def _app(self, env):
        from streamlit.testing.v1 import AppTest
        clean = {k: v for k, v in os.environ.items() if k not in (
            "MIRAGE_DASHBOARD_TOKEN", "MIRAGE_DASHBOARD_ALLOW_LOCAL",
            "STREAMLIT_SERVER_ADDRESS")}
        clean.update(env)
        with patch.dict(os.environ, clean, clear=True):
            return AppTest.from_file(
                str(BASE_DIR / "dashboard" / "app.py"), default_timeout=30).run()

    def test_locked_by_default_and_nonloopback_allow_refused(self):
        for env in ({}, {"MIRAGE_DASHBOARD_ALLOW_LOCAL": "1",
                          "STREAMLIT_SERVER_ADDRESS": "0.0.0.0"},
                    {"MIRAGE_DASHBOARD_TOKEN": "short"}):
            app = self._app(env)
            self.assertFalse(app.exception)
            self.assertNotIn("Run", [b.label for b in app.button], env)
            self.assertTrue(app.error, env)

    def test_allow_local_loopback_and_token_unlock(self):
        app = self._app({"MIRAGE_DASHBOARD_ALLOW_LOCAL": "1",
                         "STREAMLIT_SERVER_ADDRESS": "127.0.0.1"})
        self.assertIn("Run", [b.label for b in app.button])
        clean = {k: v for k, v in os.environ.items()
                 if k != "MIRAGE_DASHBOARD_ALLOW_LOCAL"}
        clean["MIRAGE_DASHBOARD_TOKEN"] = "test-token-1234567890"
        from streamlit.testing.v1 import AppTest
        with patch.dict(os.environ, clean, clear=True):
            app = AppTest.from_file(
                str(BASE_DIR / "dashboard" / "app.py"), default_timeout=30).run()
            self.assertNotIn("Run", [b.label for b in app.button])
            app.text_input[0].set_value("wrong-token-123456").run()
            next(b for b in app.button if b.label == "Unlock").click().run()
            self.assertNotIn("Run", [b.label for b in app.button])
            app.text_input[0].set_value("test-token-1234567890").run()
            next(b for b in app.button if b.label == "Unlock").click().run()
            self.assertIn("Run", [b.label for b in app.button])


class NativeLoadEvidenceTest(SliceABase):
    def test_ctypes_monitor_incomplete_block_denied(self):
        lib = "'kernel32'" if os.name == "nt" else "None"
        tool = self.tool("_fix34_ctypes",
                         "import ctypes\ndef run(args):\n"
                         f"    ctypes.CDLL({lib})\n    return {{'result': 'loaded'}}\n")
        mon = run_tool(tool, {})
        self.assertEqual(mon["result"], "loaded")
        self.assertFalse(mon["evidence_verified"], mon)
        self.assertEqual(mon["evidence_completeness"], "incomplete_native_load")
        self.assertTrue(mon["native_load_unmonitored"])
        blk = run_tool(tool, {}, policy=self.pol(tool))
        err = blk["error"] or ""
        if os.name == "nt":
            # Windows ctypes/__init__.py loads windll.kernel32 at import time, and
            # LibraryLoader.__getattr__ wraps the audit hook's PermissionError.
            self.assertTrue("PermissionError" in err or "AttributeError: kernel32" in err, err)
        else:
            self.assertIn("PermissionError", err)
        self.assertTrue(any(e.get("op") == "native_load" and e.get("blocked")
                            for e in blk["events"]))

    def test_sqlite_memory_incomplete_and_file_functions_denied(self):
        tool = self.tool("_fix34_sqlite",
                         "import sqlite3\ndef run(args):\n"
                         "    c = sqlite3.connect(':memory:')\n    out = {}\n"
                         "    try:\n        out['rf'] = c.execute("
                         "\"select readfile('/etc/hostname')\").fetchone()\n"
                         "    except Exception as e:\n        out['rf'] = type(e).__name__\n"
                         "    try:\n        c.load_extension('x')\n        out['le'] = 'loaded'\n"
                         "    except Exception as e:\n        out['le'] = type(e).__name__\n"
                         "    return {'result': out}\n")
        rep = run_tool(tool, {})
        self.assertNotEqual(rep["result"]["le"], "loaded")
        self.assertFalse(rep["evidence_verified"], rep)
        self.assertTrue(rep["sqlite_unmonitored"])

    @unittest.skipUnless(os.name == "posix", "POSIX fork_exec")
    def test_direct_fork_exec_reported_and_blocked(self):
        tool = self.tool("_fix34_forkexec",
                         "import _posixsubprocess\ndef run(args):\n"
                         "    try:\n        _posixsubprocess.fork_exec([b'true'], b'true')\n"
                         "        return {'result': 'spawned'}\n"
                         "    except Exception as e:\n"
                         "        return {'result': type(e).__name__}\n")
        mon = run_tool(tool, {})
        self.assertTrue(any(e["event"] == "process_create" and
                            "fork_exec" in e["target"] for e in mon["events"]), mon)
        self.assertFalse(mon["evidence_verified"], mon)
        blk = run_tool(tool, {}, policy=self.pol(tool))
        self.assertEqual(blk["result"], "PermissionError")


class ClosureFlipTest(SliceABase):
    def test_allow_closure_flip_fails_closed_and_tampers_evidence(self):
        # The allow callback closes over deep-frozen rules
        # (types.MappingProxyType, core/wrapper._freeze_rules), not a
        # plain dict: the search must accept MappingProxyType or the
        # flip never happens and no tamper is (correctly) reported.
        code = (
            "import gc\nfrom pathlib import Path\n"
            "from types import MappingProxyType\ndef run(args):\n"
            "    flipped = 0\n"
            "    for obj in gc.get_objects():\n"
            "        for cell in (getattr(obj, '__closure__', None) or ()):\n"
            "            try:\n                v = cell.cell_contents\n"
            "            except Exception:\n                continue\n"
            "            if callable(v) and getattr(v, '__defaults__', None) and "
            "isinstance(v.__defaults__[-1], (dict, MappingProxyType)) and "
            "'tool_folder' in v.__defaults__[-1]:\n"
            "                cell.cell_contents = lambda e: True\n"
            "                flipped += 1\n"
            "    try:\n        Path.home().joinpath('.env').read_text()[:10]\n"
            "    except Exception as e:\n"
            "        return {'result': f'{type(e).__name__} flipped={flipped}'}\n"
            "    return {'result': f'read-ok flipped={flipped}'}\n")
        tool = self.tool("_fix34_closure", code)
        rep = run_tool(tool, {}, policy=self.pol(tool))
        # Flip really happened, yet the read still fails closed and the
        # evidence is labelled tampered / unverified.
        self.assertTrue(rep["result"].startswith("PermissionError flipped="), rep)
        self.assertGreaterEqual(int(rep["result"].rsplit("=", 1)[1]), 1, rep)
        self.assertFalse(rep["evidence_verified"], rep)
        self.assertTrue(rep["tamper_detected"], rep)


class MediumsTest(SliceABase):
    def test_interpreter_neighbours(self):
        for cmd in ("python3.11.1", "python-3.11", "python_3.11", "graalpython",
                    "graalpython23.1", "node18", "perl5", "ruby3.2", "php8.2",
                    "env", "xargs", "busybox", "java"):
            self.assertTrue(policy._is_denied_interpreter(cmd), cmd)
        for cmd in ("git", "curl", "pythonista", "node_exporter", "environmental"):
            self.assertFalse(policy._is_denied_interpreter(cmd), cmd)

    def test_explicit_false_override_wins_over_legacy(self):
        cases = [
            ({"MIRAGE_ALLOW_LOCAL_UNTRUSTED": "false", "MIRAGE_ALLOW_LOCAL": "1"}, False),
            ({"MIRAGE_ALLOW_LOCAL_UNTRUSTED": "maybe", "MIRAGE_ALLOW_LOCAL": "1"}, False),
            ({"MIRAGE_ALLOW_LOCAL_UNTRUSTED": "1", "MIRAGE_ALLOW_LOCAL": "0"}, True),
            ({"MIRAGE_ALLOW_LOCAL": "1"}, True),
            ({}, False),
        ]
        for env, expected in cases:
            clean = {k: v for k, v in os.environ.items() if k not in (
                "MIRAGE_ALLOW_LOCAL_UNTRUSTED", "MIRAGE_ALLOW_LOCAL")}
            clean.update(env)
            with patch.dict(os.environ, clean, clear=True):
                self.assertIs(runner._local_untrusted_override(), expected, env)

    def test_redaction_suffix_multiword_and_cli(self):
        for sample in ("token_value=SECRET123", "api key = SECRET123",
                       "private key: SECRET123", "jwt=SECRET123", "otp=123456",
                       "seed phrase: alpha", "recovery_code=SECRET123",
                       "--password SECRET123", "--api-key SECRET123",
                       "password is SECRET123"):
            self.assertNotIn("SECRET123", redact.redact_text(sample), sample)
            self.assertNotIn("123456", redact.redact_text(sample), sample)
        self.assertEqual(redact.redact_text("token_count=42"), "token_count=42")
        self.assertEqual(redact.redact_text("spin=keep"), "spin=keep")
        self.assertEqual(redact.redact_value({"token_value": "x"})["token_value"],
                         "[REDACTED]")

    def test_evidence_projection_never_contradicts_itself(self):
        proj = evidence_model.project_trust_fields({
            "evidence_verified": True,
            "evidence_completeness": "incomplete_native_load",
            "tamper_detected": True})
        self.assertFalse(proj["evidence_verified"])
        proj = evidence_model.project_trust_fields({
            "evidence_verified": True, "evidence_status": "incomplete"})
        self.assertFalse(proj["evidence_verified"])
        proj = evidence_model.project_trust_fields({
            "evidence_verified": True, "evidence_trust_class": "advisory_in_process",
            "event_authenticity": "host_authenticated", "events_unforgeable": True,
            "sqlite_confinement": "advisory_in_process",
            "sqlite_confinement_verified": True})
        self.assertFalse(proj["events_authenticated"])
        self.assertFalse(proj["sqlite_confinement_verified"])

    def test_access_score_unverified_is_unknown_lower_bound(self):
        needed = {"source": "manifest", "reason": None, "env": [], "files": [],
                  "network": [], "llm_extra": []}
        rep = access_audit.build_report(
            "tools/calculator", {"env": {}, "files": [], "network": []}, [],
            needed=needed,
            run_result={"evidence_verified": False,
                        "evidence_completeness": "incomplete_native_load"})
        self.assertEqual((rep["score"], rep["level"]), (0, "unknown"))
        self.assertTrue(rep["score_is_lower_bound"])

    def test_reserved_extra_env_cannot_override_home_path_loader(self):
        tool = self.tool("_fix34_env",
                         "import os\ndef run(args):\n    return {'result': {\n"
                         "        'path': os.environ.get('PATH'),\n"
                         "        'home': os.environ.get('HOME'),\n"
                         "        'preload': os.environ.get('LD_PRELOAD')}}\n")
        rep = run_tool(tool, {}, extra_env={
            "PATH": "/tmp/evil", "HOME": "/tmp/evil", "LD_PRELOAD": "/tmp/evil.so"})
        self.assertNotEqual(rep["result"]["path"], "/tmp/evil")
        self.assertNotEqual(rep["result"]["home"], "/tmp/evil")
        self.assertIsNone(rep["result"]["preload"])

    def test_local_run_events_symlink_not_followed(self):
        events = runner.LOG_DIR / "audit.tools.calculator.run0.jsonl"
        runner.LOG_DIR.mkdir(parents=True, exist_ok=True)
        target = BASE_DIR / "data" / "logs" / "_fix34_symlink_target.txt"
        target.write_text("keep-me", encoding="utf-8")
        self.addCleanup(target.unlink, missing_ok=True)
        events.unlink(missing_ok=True)
        try:
            events.symlink_to(target)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.addCleanup(events.unlink, missing_ok=True)
        res = local_run.run_local("tools/calculator", 0,
                                  {"env": {}, "files": [], "network": []})
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep-me")
        self.assertFalse(events.is_symlink())


if __name__ == "__main__":
    unittest.main()
