import unittest

from verification.coverage_report import coverage


class CoverageTests(unittest.TestCase):
    def test_coverage_separates_target_and_achieved(self):
        report = coverage(
            bugs=[{"subsystem": "browser", "status": "deferred"}],
            invariants=[{"assurance_target": "E3", "assurance_achieved": "E1"}],
            references=[{"classification": "originating_fix"}],
        )
        self.assertEqual(report["assurance_target"], {"E3": 1})
        self.assertEqual(report["assurance_achieved"], {"E1": 1})
        self.assertEqual(report["unclassified_references"], 0)

    def test_unclassified_references_and_blank_deferrals_are_counted(self):
        report = coverage(
            bugs=[{"subsystem": "browser", "status": "deferred", "deferred_reason": "  "}],
            invariants=[],
            references=[{"classification": "unreviewed"}],
        )
        self.assertEqual(report["unclassified_references"], 1)
        self.assertEqual(report["blank_deferrals"], 1)

    def test_high_criticality_counterexample_is_counted(self):
        report = coverage(
            bugs=[{"subsystem": "browser", "status": "counterexample", "invariant_ids": ["INV-BRW-001"]}],
            invariants=[{"invariant_id": "INV-BRW-001", "criticality": "high", "assurance_target": "E1", "assurance_achieved": "E1"}],
            references=[],
        )
        self.assertEqual(report["critical_high_counterexamples"], 1)


if __name__ == "__main__":
    unittest.main()
