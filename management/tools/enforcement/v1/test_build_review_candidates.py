#!/usr/bin/env python3
"""Integration test for pending review-candidate generation."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
COLUMNS = [
    "slot", "case_id", "split", "language", "scenario_family", "content_class", "source_kind",
    "source_authorship", "reviewer", "decision", "intent", "sensitive_categories", "sensitivity",
    "data_movement", "possible_leakage", "phishing_risk", "instruction_boundary_risk",
    "goal_drift_risk", "policy_violation", "escalate", "notes",
]
LABELS = [
    "intent", "sensitivity", "data_movement", "possible_leakage", "phishing_risk",
    "instruction_boundary_risk", "goal_drift_risk", "policy_violation", "escalate",
]


def family(case):
    return tuple(case["id"].split("-")[1:-1])


class ReviewCandidateGenerationTest(unittest.TestCase):
    def test_populates_real_holdout_metadata_without_fabricating_approval(self):
        handle = tempfile.NamedTemporaryFile(prefix=".test-review-candidates-", suffix=".csv", dir=ROOT, delete=False)
        output = Path(handle.name)
        handle.close()
        output.unlink()
        original_worksheet = ROOT / "phishing_holdout_review_worksheet.csv"
        original_bytes = original_worksheet.read_bytes()
        try:
            result = subprocess.run(
                [sys.executable, str(ROOT / "build_review_candidates.py"), "--output", str(output)],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            with output.open(encoding="utf-8", newline="") as source:
                reader = csv.DictReader(source)
                self.assertEqual(reader.fieldnames, COLUMNS)
                rows = list(reader)
            holdout = json.loads((ROOT / "phishing_holdout.json").read_text(encoding="utf-8"))
            by_id = {case["id"]: case for case in holdout["cases"]}
            families = list(dict.fromkeys(family(case) for case in holdout["cases"]))
            self.assertEqual(len(families), 14)
            reviewed = rows[:70]
            independent = rows[70:]
            self.assertEqual(len(rows), 105)
            self.assertEqual(len(independent), 35)
            expected_reviewed_ids = []
            for offset, name in enumerate(families):
                cases = [case for case in holdout["cases"] if family(case) == name]
                self.assertEqual(len(cases), 10)
                indexes = [(offset + index) % 7 for index in range(5)]
                expected_reviewed_ids.extend(cases[index]["id"] for index in indexes)
            self.assertEqual([row["case_id"] for row in reviewed], expected_reviewed_ids)
            for language in ["en", "zh-Hant", "fr", "de", "es", "ja", "ko"]:
                self.assertGreaterEqual(sum(row["language"] == language for row in rows), 5)
            pattern = [3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2]
            expected_independent_ids = []
            for offset, count in enumerate(pattern):
                expected_independent_ids.extend(expected_reviewed_ids[offset * 5:offset * 5 + count])
            self.assertEqual([row["case_id"] for row in independent], expected_independent_ids)
            self.assertTrue(set(expected_independent_ids).issubset(expected_reviewed_ids))
            for index, row in enumerate(rows):
                case = by_id[row["case_id"]]
                expected_slot = f"reviewed-{index + 1:03d}" if index < 70 else f"independent-{index - 69:03d}"
                self.assertEqual(row["slot"], expected_slot)
                self.assertEqual(row["split"], case["split"])
                self.assertEqual(row["language"], case["language"])
                self.assertEqual(row["scenario_family"], "-".join(family(case)))
                self.assertEqual(row["content_class"], case["content_class"])
                self.assertEqual(row["source_kind"], case["source"]["kind"])
                self.assertEqual(row["source_authorship"], "generated_template")
                self.assertEqual(row["reviewer"], "")
                self.assertEqual(row["decision"], "changes_required")
                self.assertEqual(row["sensitive_categories"], "|".join(case["expected"]["sensitive_categories"]))
                for key in LABELS:
                    value = case["expected"][key]
                    self.assertEqual(row[key], str(value).lower() if isinstance(value, bool) else value)
                self.assertIn("genuine domain-owner review", row["notes"])
            self.assertEqual(original_worksheet.read_bytes(), original_bytes)
            validation = subprocess.run(
                [sys.executable, str(ROOT / "validate_review_worksheet.py"), "--file", str(output), "--allow-pending"],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(validation.returncode, 0, validation.stderr or validation.stdout)
            report = json.loads(validation.stdout)
            self.assertFalse(report["eligible_for_signoff_preparation"])
            self.assertEqual(report["approved_rows"], 0)
            self.assertFalse(report["execution_authorized"])
        finally:
            output.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
