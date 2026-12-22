import unittest

import fake_env


class FakeEnvTest(unittest.TestCase):
    def test_create_and_delete(self):
        home = fake_env.create()
        try:
            for name in fake_env.FILES:
                text = (home / name).read_text(encoding="utf-8")
                self.assertIn("FAKE", text)
                self.assertIn("12345", text)
        finally:
            fake_env.destroy(home)
        self.assertFalse(home.exists())


if __name__ == "__main__":
    unittest.main()
