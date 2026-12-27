import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VALIDATOR = ROOT / "validate_ledger.py"


def valid_documents():
    bug = {
        "bug_id": "BUG-0001",
        "fix_commits": ["a" * 40],
        "merge_commits": [],
        "duplicate_of": "",
        "subsystem": "semantic",
        "source_files": ["agent/themis/semantic.go"],
        "symptom": "synthetic symptom",
        "root_cause": "synthetic root cause",
        "invariant_ids": ["INV-SEM-001"],
        "seed_tests": [],
        "status": "verified",
        "deferred_reason": "",
        "counterexample_artifacts": [],
    }
    invariant = {
        "invariant_id": "INV-SEM-001",
        "statement": "For every generated input the safety contract holds.",
        "kind": "validation",
        "generator": "generatedInputs",
        "oracle": "independentSafetyOracle",
        "assurance_target": "E1",
        "finite_domain": None,
        "property_tests": ["TestGeneratedSafety"],
        "proof_artifacts": [],
        "mutation_manifest": "verification/mutation/pilot-manifest.json",
        "criticality": "critical",
        "review_status": "approved",
        "source_evidence": ["agent/themis/semantic.go"],
    }
    return {"bugs": [bug]}, {"invariants": [invariant]}


class LedgerValidationTests(unittest.TestCase):
    def run_validator(self, bugs, registry):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory)
            (root / "bugs.json").write_text(json.dumps(bugs), encoding="utf-8")
            (root / "registry.json").write_text(json.dumps(registry), encoding="utf-8")
            return subprocess.run(
                ["python", str(VALIDATOR), "--bugs", root / "bugs.json", "--registry", root / "registry.json"],
                capture_output=True,
                text=True,
            )

    def test_valid_documents_pass(self):
        bugs, registry = valid_documents()
        result = self.run_validator(bugs, registry)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_duplicate_bug_id_fails(self):
        bugs, registry = valid_documents()
        bugs["bugs"].append(copy.deepcopy(bugs["bugs"][0]))
        self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)

    def test_unknown_invariant_reference_fails(self):
        bugs, registry = valid_documents()
        bugs["bugs"][0]["invariant_ids"] = ["INV-MISSING"]
        self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)

    def test_verified_bug_requires_generalized_invariant(self):
        bugs, registry = valid_documents()
        bugs["bugs"][0]["invariant_ids"] = []
        self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)

    def test_e2_requires_finite_domain(self):
        bugs, registry = valid_documents()
        registry["invariants"][0]["assurance_target"] = "E2"
        self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)


if __name__ == "__main__":
    unittest.main()
