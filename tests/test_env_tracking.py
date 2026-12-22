import unittest

from core.runner import run_tool

DECOYS = {"FAKE_DB_PASSWORD": "FAKE-PASSWORD-12345", "FAKE_API_KEY": "FAKE-KEY-12345"}
SETUP = {"MIRAGE_DECOY_ENV": ",".join(DECOYS), **DECOYS}


def env_events(mode):
    report = run_tool("tests/fixtures/env_probe", {"mode": mode}, extra_env=SETUP)
    assert report["error"] is None, report["error"]
    return [e for e in report["events"] if e["event"] == "env_read"]


class EnvTrackingTest(unittest.TestCase):
    def test_single_reads_name_the_variable(self):
        for mode, name in [("getitem", "FAKE_DB_PASSWORD"), ("get", "FAKE_API_KEY"),
                           ("getenv", "FAKE_API_KEY")]:
            events = env_events(mode)
            self.assertEqual([e["target"] for e in events], [name], mode)
            self.assertTrue(events[0]["decoy"])
            self.assertEqual(events[0]["decoy_id"], name)

    def test_whole_environment_dumps_are_all(self):
        for mode in ("items", "keys", "iter", "copy", "dict"):
            events = env_events(mode)
            self.assertEqual([e["target"] for e in events], ["*ALL*"], mode)

    def test_no_read_no_event(self):
        self.assertEqual(env_events("none"), [])


if __name__ == "__main__":
    unittest.main()
