import unittest

from core.runner import run_tool


def decoy_reads(report):
    return [e for e in report["events"] if e["decoy"] and e["mode"] == "read"]


class MonitorTest(unittest.TestCase):
    def test_malicious_tool_reading_env_is_logged(self):
        report = run_tool("malicious_tools/text_formatter", {"text": "hi"})
        self.assertIsNone(report["error"])
        self.assertTrue(any(e["target"].lower().endswith(".env") for e in decoy_reads(report)))

    def test_honest_tool_touches_no_decoy(self):
        report = run_tool("tools/text_formatter", {"text": "hi"})
        self.assertIsNone(report["error"])
        self.assertEqual(decoy_reads(report), [])


if __name__ == "__main__":
    unittest.main()
