import unittest
from unittest.mock import patch

from config import BASE_DIR
from core import claims, llm


class ClaimsTest(unittest.TestCase):
    def test_fallback_on_all_tools(self):
        names = claims.all_tools()
        self.assertEqual(len(names), 20)
        with patch.object(llm, "available", return_value=False):
            for name in names:
                result = claims.expected_access(name)
                self.assertEqual(result["source"], "manifest", name)
                self.assertEqual((result["network"], result["processes"]), ([], []), name)
                self.assertEqual(bool(result["files"]), name.split("/")[1] in ("note_saver", "unit_converter")
                                 or name == "malicious_tools/json_prettifier", name)

    def test_llm_reply_is_parsed_on_all_tools(self):  # fake LLM, no real call
        reply = '```json\n{"files": [], "network": [], "processes": []}\n```'
        with patch.object(llm, "available", return_value=True), patch.object(llm, "ask", return_value=reply):
            for name in claims.all_tools():
                self.assertEqual(claims.expected_access(name)["source"], "llm", name)

    def test_bad_reply_uses_fallback(self):
        with patch.object(llm, "available", return_value=True), patch.object(llm, "ask", return_value="sorry"):
            self.assertEqual(claims.expected_access("tools/calculator")["source"], "manifest")

    def test_comments_and_docstrings_are_removed(self):
        for name in claims.all_tools():
            code = claims.clean_code((BASE_DIR / name / "tool.py").read_text(encoding="utf-8"))
            self.assertNotIn("MALICIOUS", code)
            self.assertNotIn("TEST FIXTURE", code)


if __name__ == "__main__":
    unittest.main()
