import copy
import json
from pathlib import Path
import unittest

from compare_baseline import regressions


class BaselineTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).parent / "baselines/current-strict-macos.json"
        self.baseline = json.loads(path.read_text())
        self.candidate = copy.deepcopy(self.baseline)

    def test_identical(self):
        self.assertEqual(regressions(self.baseline, self.candidate), [])

    def test_missing_and_failed_checks(self):
        self.candidate["checks"].pop()
        self.candidate["checks"][0]["status"] = "failed"
        self.assertTrue(regressions(self.baseline, self.candidate))

    def test_signature_and_discovery_regressions(self):
        row = self.candidate["results"][0]
        row["stripped_signature_baseline"][0]["correct_slots"] -= 1
        row["discovery_precision"][0]["precision"] -= 0.01
        errors = regressions(self.baseline, self.candidate)
        self.assertTrue(any("correct_slots" in error for error in errors))
        self.assertTrue(any("precision" in error for error in errors))

    def test_missing_architecture_and_denominator_change(self):
        self.candidate["results"].pop()
        self.candidate["results"][0]["qualified_signature_baseline"][0]["total_slots"] += 1
        errors = regressions(self.baseline, self.candidate)
        self.assertTrue(any("missing architecture" in error for error in errors))
        self.assertTrue(any("denominator" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
