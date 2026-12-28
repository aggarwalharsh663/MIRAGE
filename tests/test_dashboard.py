import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from config import BASE_DIR
from core import db, llm
from core.uploads import save_upload
from mirage import sandbox


class DashboardTest(unittest.TestCase):
    def setUp(self):
        # Local-demo gate: explicit allow + loopback bind (see dashboard/app.py).
        env = patch.dict(os.environ, {
            "MIRAGE_DASHBOARD_ALLOW_LOCAL": "1",
            "STREAMLIT_SERVER_ADDRESS": "127.0.0.1",
        })
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("MIRAGE_DASHBOARD_TOKEN", None)

    def test_run_malicious_tool(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, "DB_PATH", Path(tmp) / "t.db"), \
                patch.object(llm, "available", return_value=False):
            app = AppTest.from_file(str(BASE_DIR / "dashboard" / "app.py"), default_timeout=30).run()
            app.selectbox[0].select("malicious_tools/text_formatter").run()
            next(b for b in app.button if b.label == "Run").click().run()
            self.assertFalse(app.exception)
            self.assertTrue(any("Risk score 50 of 100" in m.value for m in app.markdown))
            self.assertTrue(any("decoy" in e.value for e in app.error))
            next(b for b in app.button if b.label == "Block and rerun").click().run()
            self.assertFalse(app.exception)
            self.assertEqual([m.value for m in app.metric], ["50 / 100", "0 / 100"])

    def test_bad_upload_rejected(self):
        for manifest in (b"not json", json.dumps({"name": "../.."}).encode()):
            with self.assertRaises(ValueError):
                save_upload(b"", manifest)

    def test_docker_unavailable_shows_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, "DB_PATH", Path(tmp) / "t.db"), \
                patch.object(llm, "available", return_value=False), \
                patch.object(sandbox, "_ensure_docker_ready", side_effect=sandbox.DockerUnavailableError("no docker")):
            app = AppTest.from_file(str(BASE_DIR / "dashboard" / "app.py"), default_timeout=30).run()
            next(b for b in app.button if b.label == "Run Access Audit").click().run()
            self.assertFalse(app.exception)
            self.assertTrue(any("Docker is not running; use local mode" in e.value for e in app.error))


if __name__ == "__main__":
    unittest.main()
