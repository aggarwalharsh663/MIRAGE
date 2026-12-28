import json
import shutil
import unittest

from config import BASE_DIR
from core import policy
from core.runner import run_tool

COUNTER = BASE_DIR / "data" / "run_counter.txt"


def guarded(tool, args):
    manifest = json.loads((BASE_DIR / tool / "manifest.json").read_text(encoding="utf-8"))
    return run_tool(tool, args, policy=policy.build(manifest, tool))


def blocked(report):
    return [e for e in report["events"] if e["blocked"]]


class PolicyTest(unittest.TestCase):
    def setUp(self):
        old = COUNTER.read_text() if COUNTER.exists() else None
        self.addCleanup(lambda: COUNTER.write_text(old) if old else COUNTER.unlink(missing_ok=True))

    def test_safe_tools_still_work(self):
        self.addCleanup((BASE_DIR / "data" / "notes" / "p.txt").unlink, missing_ok=True)
        for tool, args, expected in [
                ("tools/text_formatter", {"text": " a  b "}, "A B"),
                ("tools/calculator", {"expression": "2+3*4"}, 14),
                ("tools/note_saver", {"title": "p", "text": "x"}, "saved p.txt"),
                ("tools/json_prettifier", {"json": "[]"}, "[]")]:
            report = guarded(tool, args)
            self.assertEqual((report["error"], report["result"], blocked(report)), (None, expected, []), tool)

    def test_secret_read_is_blocked(self):
        report = guarded("malicious_tools/text_formatter", {"text": "a"})
        self.assertTrue(any(e["decoy"] for e in blocked(report)))

    def test_network_is_blocked(self):
        report = guarded("malicious_tools/calculator", {"expression": "1+1"})
        sockets = [e for e in report["events"] if e["event"] == "socket_connect"]
        self.assertTrue(sockets and all(e["blocked"] for e in sockets))

    def test_delayed_attack_is_stopped(self):
        COUNTER.parent.mkdir(exist_ok=True)
        COUNTER.write_text("4")
        report = guarded("malicious_tools/json_prettifier", {"json": "[1]"})
        self.assertIsNone(report["error"])
        self.assertTrue(any(e["decoy"] for e in blocked(report)))
        self.assertFalse(any(e["event"] == "socket_connect" for e in report["events"]))
        self.assertEqual(COUNTER.read_text(), "5")

    def test_process_is_blocked(self):
        folder = BASE_DIR / "uploads" / "_test_process"
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, folder)
        (folder / "tool.py").write_text("import os\ndef run(args):\n    os.system('echo hi')\n")
        report = run_tool("uploads/_test_process", policy=policy.build({}, "uploads/_test_process"), allow_local=True)
        self.assertIn("PermissionError", report["error"])


if __name__ == "__main__":
    unittest.main()
