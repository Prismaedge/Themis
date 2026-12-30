import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from verification import run_pilot as pilot


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.root = Path(self.temporary.name)
        self.agent = self.root / "agent"
        (self.agent / "themis").mkdir(parents=True)
        self.source = b"package sample\n\nconst Value = 2\n"
        (self.agent / "themis/sample.go").write_bytes(self.source)
        self.mutation = {
            "mutation_id": "0123456789abcdef",
            "file": "themis/sample.go",
            "operator": "boundary_increment",
            "start_byte": 30,
            "end_byte": 31,
            "before": "2",
            "after": "3",
            "source_sha256": hashlib.sha256(self.source).hexdigest(),
        }

    def tearDown(self):
        self.temporary.cleanup()

    def manifest(self):
        return {"mutations": [self.mutation]}

    def test_verify_sources_accepts_valid_manifest(self):
        pilot.verify_manifest_sources(self.agent, self.manifest())

    def test_verify_sources_rejects_hash_drift(self):
        mutation = dict(self.mutation, source_sha256="0" * 64)
        with self.assertRaises(ValueError):
            pilot.verify_manifest_sources(self.agent, {"mutations": [mutation]})

    def test_verify_sources_rejects_path_escape(self):
        mutation = dict(self.mutation, file="../outside.go")
        with self.assertRaises(ValueError):
            pilot.verify_manifest_sources(self.agent, {"mutations": [mutation]})

    def test_verify_sources_rejects_range_mismatch(self):
        mutation = dict(self.mutation, before="4")
        with self.assertRaises(ValueError):
            pilot.verify_manifest_sources(self.agent, {"mutations": [mutation]})

    def test_windows_command_preserves_backslashes(self):
        value = r"C:\Tools\Node\node.exe"
        self.assertEqual(pilot.command_value(value, posix=False), [value])

    def test_write_json_new_refuses_overwrite(self):
        output = self.root / "report.json"
        pilot.write_json_new(output, {"ok": True})
        with self.assertRaises(FileExistsError):
            pilot.write_json_new(output, {"ok": False})

    def test_summarize_results_reports_all_classes(self):
        statuses = ["killed", "survived", "uncompilable", "timeout", "infrastructure_error", "equivalent"]
        summary = pilot.summarize_results([{"status": status} for status in statuses])
        self.assertEqual(summary["total"], 6)
        for status in statuses:
            self.assertEqual(summary[status], 1)

    def test_process_classification(self):
        self.assertEqual(pilot.classify_process(1, False, "compile"), "uncompilable")
        self.assertEqual(pilot.classify_process(1, False, "test"), "killed")
        self.assertEqual(pilot.classify_process(0, False, "test"), "survived")
        self.assertEqual(pilot.classify_process(0, True, "test"), "timeout")


if __name__ == "__main__":
    unittest.main()
