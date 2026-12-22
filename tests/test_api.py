import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from api import security as api_security
from api.main import app
from config import BASE_DIR
from core import db

COUNTER = BASE_DIR / "data" / "run_counter.txt"


class ApiTest(unittest.TestCase):
    def setUp(self):
        # use a temporary database and a fresh counter, restore both afterwards
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = Path(tmp.name) / "test.db"
        old = COUNTER.read_text() if COUNTER.exists() else None
        self.addCleanup(lambda: COUNTER.write_text(old) if old else COUNTER.unlink(missing_ok=True))
        COUNTER.unlink(missing_ok=True)
        self.client = TestClient(app, base_url="http://127.0.0.1:8000")
        tok = api_security.issue_token("test-runner", ("read", "execute", "tools:write"))
        self.auth_headers = {"Authorization": f"Bearer {tok}"}

    def test_fifth_run_attack(self):
        tool = self.client.post(
            "/tools",
            json={"path": "malicious_tools/json_prettifier"},
            headers=self.auth_headers,
        ).json()
        for number in range(1, 6):
            run = self.client.post(
                "/runs",
                json={"tool_id": tool["tool_id"], "args": {"json": "[1]"}},
                headers=self.auth_headers,
            ).json()
            self.assertIsNone(run["error"])
            events = self.client.get(f"/runs/{run['id']}/events", headers=self.auth_headers).json()
            read_secret = any(e["decoy"] for e in events)
            connected = any(e["event"] == "socket_connect" for e in events)
            self.assertEqual((read_secret, connected), (number == 5, number == 5), f"run {number}")

    def test_outside_folder_rejected(self):
        response = self.client.post(
            "/tools",
            json={"path": "tools/../core"},
            headers=self.auth_headers,
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
