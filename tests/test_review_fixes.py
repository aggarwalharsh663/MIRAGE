"""Regression tests for bugs found while reviewing the merged Docker + Access Audit code."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core import access_audit, llm, local_run
from mirage import sandbox

PROBE = "tests/fixtures/env_probe"
ROOT = Path(__file__).resolve().parent.parent


class DockerGrantsTest(unittest.TestCase):
    def test_whole_home_grant_creates_all_decoys(self):
        for grant in (["~"], ["."]):
            home = sandbox._build_decoy_home(sandbox._decoy_files({"files": grant}))
            try:
                made = sorted(p.relative_to(home).as_posix() for p in home.rglob("*") if p.is_file())
                self.assertEqual(len(made), 5, grant)
                self.assertNotIn("~", made)
            finally:
                shutil.rmtree(home, ignore_errors=True)

    def test_docker_style_mock_address_matches_grant(self):
        self.assertEqual(access_audit.norm_net("('mock-server', 9999)"), access_audit.norm_net("mock-server"))


class ContainerRunnerEventsTest(unittest.TestCase):
    def run_runner(self, mode):
        tool, out = tempfile.mkdtemp(), Path(tempfile.mkdtemp()) / "e.jsonl"
        shutil.copy(ROOT / PROBE / "tool.py", tool)
        with open(Path(tool) / "manifest.json", "w", encoding="utf-8") as mf:
            json.dump({"sample_args": {"mode": mode}}, mf)
        env = dict(os.environ, MIRAGE_FAKE_HOME=tool, MIRAGE_DECOY_FILES="[]", FAKE_API_KEY="k",
                   MIRAGE_DECOY_ENV=json.dumps(["FAKE_API_KEY"]))
        subprocess.run([sys.executable, str(ROOT / "container_runner.py"), f"{tool}/tool.py", str(out)],
                       env=env, check=True, capture_output=True)
        return [json.loads(line)["target"] for line in out.read_text().splitlines()
                if json.loads(line)["type"] == "env_read"]

    def test_single_read_is_one_event(self):
        self.assertEqual(self.run_runner("get"), ["FAKE_API_KEY"])

    def test_dump_is_one_all_event(self):
        self.assertEqual(self.run_runner("dict"), ["*ALL*"])


class NeededSetLlmPathTest(unittest.TestCase):
    def test_llm_reply_is_used_and_bad_reply_falls_back(self):
        good = '{"files": [], "network": [], "processes": [], "env": ["FAKE_DB_PASSWORD"]}'
        with patch.object(llm, "available", return_value=True), patch.object(llm, "ask", return_value=good):
            needed = access_audit.needed_set(PROBE)
        self.assertEqual((needed["source"], needed["env"]), ("llm", ["env:FAKE_DB_PASSWORD"]))
        with patch.object(llm, "available", return_value=True), patch.object(llm, "ask", return_value="nope"):
            self.assertEqual(access_audit.needed_set(PROBE)["source"], "manifest")


class LocalTimeoutTest(unittest.TestCase):
    def test_local_timeout_returns_124_and_timed_out(self):
        fake_report = {"result": None, "error": "timed out", "events": []}
        with patch.object(local_run, "run_tool", return_value=fake_report):
            res = local_run.run_local(PROBE, 0, {"env": {}, "files": [], "network": []}, timeout=1)
        self.assertEqual(res["exit_code"], 124)
        self.assertTrue(res["timed_out"])


if __name__ == "__main__":
    unittest.main()
