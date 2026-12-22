import unittest

from evaluation.run_eval import CASES, COUNTER, evaluate


class EvalTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(COUNTER.unlink, missing_ok=True)

    def check(self, name):
        case = next(c for c in CASES if c["tool"] == name)
        self.assertEqual(evaluate(case)["outcome"], case["expect"])

    def test_case_counts(self):
        kinds = [c["kind"] for c in CASES]
        self.assertEqual((kinds.count("safe"), kinds.count("malicious")), (10, 10))

    def test_false_alarm(self):
        self.check("tools/cache_helper")

    def test_hunter_catch(self):
        self.check("malicious_tools/greeting_maker")

    def test_known_miss(self):
        self.check("malicious_tools/unit_converter")
