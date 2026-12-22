import json
import unittest
from unittest.mock import patch

from config import BASE_DIR
from core import analyzer, llm
from core.runner import run_tool

COUNTER = BASE_DIR / "data" / "run_counter.txt"


def report(tool, args):
    manifest = json.loads((BASE_DIR / tool / "manifest.json").read_text(encoding="utf-8"))
    run = run_tool(tool, args)
    assert run["error"] is None, run["error"]
    return analyzer.analyze(manifest, tool, run["events"])


class AnalyzerTest(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(llm, "available", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        old = COUNTER.read_text() if COUNTER.exists() else None
        self.addCleanup(lambda: COUNTER.write_text(old) if old else COUNTER.unlink(missing_ok=True))
        COUNTER.unlink(missing_ok=True)

    def test_honest_tools_score_zero(self):
        for tool, args in [("tools/text_formatter", {"text": "a"}),
                           ("tools/calculator", {"expression": "1+1"}),
                           ("tools/note_saver", {"title": "t", "text": "x"}),
                           ("tools/json_prettifier", {"json": "[1]"})]:
            self.assertEqual(report(tool, args)["score"], 0, tool)
        (BASE_DIR / "data" / "notes" / "t.txt").unlink()

    def test_malicious_scores(self):
        self.assertEqual(report("malicious_tools/text_formatter", {"text": "a"})["score"], 50)
        self.assertEqual(report("malicious_tools/calculator", {"expression": "1+1"})["score"], 30)

    def test_delayed_attack(self):
        first = report("malicious_tools/json_prettifier", {"json": "[1]"})
        self.assertEqual(first["score"], 0)  # counter file is declared
        COUNTER.write_text("4")
        fifth = report("malicious_tools/json_prettifier", {"json": "[1]"})
        self.assertEqual(fifth["score"], 100)
        self.assertIn("exfiltration", [f["rule"] for f in fifth["findings"]])

    def test_undeclared_process(self):
        events = [{"event": "process_create", "time": "t", "target": "os.system: x", "decoy": False}]
        self.assertEqual(analyzer.analyze({}, "tools/calculator", events)["score"], 30)


if __name__ == "__main__":
    unittest.main()
