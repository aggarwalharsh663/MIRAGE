import shutil
import unittest

from config import BASE_DIR
from core.hunter import STATE, hunt
from core.runner import run_tool


class HunterTest(unittest.TestCase):
    def test_finds_fifth_run_attack(self):
        before = STATE.read_text() if STATE.exists() else None
        result = hunt("malicious_tools/json_prettifier", {"json": "[1]"})
        self.assertEqual(result["revealed_by"], ["run count = 5", "run count = 10"])
        self.assertEqual(STATE.read_text() if STATE.exists() else None, before)

    def test_fake_date_and_env_reach_the_tool(self):
        folder = BASE_DIR / "uploads" / "_test_clock"
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, folder)
        (folder / "tool.py").write_text(
            "import os, time\nfrom datetime import date, datetime\n"
            "def run(args):\n    return {'result': [str(date.today()), str(datetime.now())[:10],\n"
            "            time.strftime('%Y-%m-%d'), os.getenv('CI')]}\n")
        # Operator-created probe tool: explicit local consent (derived untrusted otherwise).
        report = run_tool("uploads/_test_clock", fake_date="2030-12-25", extra_env={"CI": "true"}, allow_local=True)
        self.assertEqual(report["result"], ["2030-12-25"] * 3 + ["true"], report["error"])


if __name__ == "__main__":
    unittest.main()
