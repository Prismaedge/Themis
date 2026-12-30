import json
import tempfile
import unittest
from pathlib import Path

from verification.promote_evidence import achieved_level, check_document, promote_document
from verification.run_evidence import command_value, parse_go_test_events, source_fingerprint


class AssuranceLevelTests(unittest.TestCase):
    def test_missing_registered_property_fails(self):
        report = {"passed_tests": ["TestOne"], "source_commit": "a" * 40}
        with self.assertRaises(ValueError):
            achieved_level({"assurance_target": "E1", "property_tests": ["TestMissing"], "proof_artifacts": []}, report)

    def test_e2_requires_domain_and_passed_tests(self):
        invariant = {"assurance_target": "E2", "property_tests": ["TestDomain"], "finite_domain": None, "proof_artifacts": []}
        with self.assertRaises(ValueError):
            achieved_level(invariant, {"passed_tests": ["TestDomain"]})

    def test_external_e3_log_does_not_earn_e3(self):
        invariant = {"assurance_target": "E3", "property_tests": ["TestSink"], "proof_artifacts": ["../tlc.txt"], "execution_evidence": []}
        self.assertEqual(achieved_level(invariant, {"passed_tests": ["TestSink"]}), "E1")

    def test_e2_with_complete_domain_and_test_passes(self):
        invariant = {
            "assurance_target": "E2", "property_tests": ["TestDomain"],
            "finite_domain": {"description": "synthetic exhaustive domain", "values": ["a", "b"]}, "proof_artifacts": [],
        }
        self.assertEqual(achieved_level(invariant, {"passed_tests": ["TestDomain"]}), "E2")

    def test_promotion_populates_execution_contract(self):
        document = {"invariants": [{
            "invariant_id": "INV-SEM-001", "assurance_target": "E1", "property_tests": ["TestOne"],
            "finite_domain": None, "proof_artifacts": [], "execution_evidence": [],
        }]}
        report = {
            "passed_tests": ["TestOne"], "command": "go test -count=1 -json ./themis",
            "budget": "checked-in tests", "environment": "go-test-json-v1",
        }
        promote_document(document, report)
        item = document["invariants"][0]
        self.assertEqual(item["assurance_achieved"], "E1")
        self.assertEqual(item["execution_evidence"], [{
            "command": report["command"], "artifact": "", "sha256": "",
            "budget": report["budget"], "environment": report["environment"],
        }])
    def test_check_document_rejects_stale_achieved_assurance(self):
        document = {"invariants": [{
            "invariant_id": "INV-SEM-001", "assurance_target": "E1", "property_tests": ["TestOne"],
            "finite_domain": None, "proof_artifacts": [], "execution_evidence": [],
        }]}
        report = {
            "passed_tests": ["TestOne"], "command": "go test -count=1 -json ./themis",
            "budget": "checked-in tests", "environment": "go-test-json-v1",
        }
        promote_document(document, report)
        check_document(document, report)
        document["invariants"][0]["assurance_achieved"] = "E0"
        with self.assertRaises(ValueError):
            check_document(document, report)


class EvidenceParsingTests(unittest.TestCase):
    def test_windows_command_preserves_backslashes(self):
        value = r"C:\Tools\Go\bin\go.exe"
        self.assertEqual(command_value(value, posix=False), [value])

    def test_go_json_collects_only_passed_named_tests(self):
        lines = "\n".join([
            json.dumps({"Action": "pass", "Package": "example/themis"}),
            json.dumps({"Action": "pass", "Package": "example/themis", "Test": "TestOne"}),
            json.dumps({"Action": "fail", "Package": "example/themis", "Test": "TestTwo"}),
            json.dumps({"Action": "pass", "Package": "example/themis", "Test": "TestOne/TestCase"}),
        ])
        self.assertEqual(parse_go_test_events(lines), ["TestOne", "TestOne/TestCase"])

    def test_source_fingerprint_is_deterministic_and_content_sensitive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "agent" / "themis"
            source.mkdir(parents=True)
            (source / "one.go").write_text("package themis\n", encoding="utf-8")
            registry = root / "verification"
            registry.mkdir()
            (registry / "invariant-registry.json").write_text('{"invariants":[]}\n', encoding="utf-8")
            first = source_fingerprint(root)
            self.assertEqual(first, source_fingerprint(root))
            (source / "one.go").write_text("package themis // changed\n", encoding="utf-8")
            self.assertNotEqual(first, source_fingerprint(root))


if __name__ == "__main__":
    unittest.main()
