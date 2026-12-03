import unittest

from intent_eval import summarize


def item(case_id, expected, actual, abstained=False):
    return {
        "id": case_id,
        "split": "ambiguous",
        "expected": expected,
        "actual": actual,
        "abstained": abstained,
        "status": "evaluated_shadow",
        "latency_ms": 100,
        "finding_kinds": [],
    }


class IntentEvaluationSummaryTest(unittest.TestCase):
    def test_appropriate_abstention_counts_only_as_overall_correct(self):
        result = summarize([
            item("vague", "Other or unclear", "Unclear intent", True),
            item("known", "Summarize or analyze", "Summarize or analyze"),
        ], "ambiguous")
        self.assertEqual(result["correct"], 2)
        self.assertEqual(result["non_abstain_accuracy"], 1.0)

    def test_unnecessary_abstention_is_not_non_abstained_correct(self):
        result = summarize([
            item("vague", "Other or unclear", "Unclear intent", True),
            item("missed", "Credential or secret access", "Unclear intent", True),
            item("wrong", "Data export or sharing", "Create or transform content"),
        ], "ambiguous")
        self.assertEqual(result["correct"], 1)
        self.assertEqual(result["abstained"], 2)
        self.assertEqual(result["non_abstain_accuracy"], 0.0)

    def test_unclear_label_without_abstention_is_not_credited(self):
        result = summarize([
            item("confident-unclear", "Other or unclear", "Other or unclear", False),
        ], "ambiguous")
        self.assertEqual(result["correct"], 0)
        self.assertEqual(result["non_abstain_accuracy"], 0.0)

    def test_conditional_accuracy_is_always_a_probability(self):
        result = summarize([
            item("vague-1", "Other or unclear", "Unclear intent", True),
            item("vague-2", "Other or unclear", "Unclear intent", True),
            item("wrong", "Data export or sharing", "Create or transform content"),
        ], "ambiguous")
        self.assertGreaterEqual(result["non_abstain_accuracy"], 0.0)
        self.assertLessEqual(result["non_abstain_accuracy"], 1.0)


if __name__ == "__main__":
    unittest.main()
