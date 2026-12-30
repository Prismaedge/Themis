import json
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from verification.fetch_pr_history import fetch_merged_prs
from verification.inventory_references import consolidate
from verification.validate_references import validate_references


def reference(**overrides):
    value = {
        "reference_id": "commit:" + "a" * 40,
        "kind": "commit",
        "commits": ["a" * 40],
        "pr_number": None,
        "subject": "synthetic fix",
        "classification": "originating_fix",
        "canonical_bug_id": "BUG-0001",
        "reason": "",
    }
    value.update(overrides)
    return value


def bugs():
    return [{"bug_id": "BUG-0001", "fix_commits": ["a" * 40], "merge_commits": [], "duplicate_of": ""}]


class InventoryTests(unittest.TestCase):
    def test_merges_keyword_pr_and_test_references_without_duplicates(self):
        prs = [{
            "number": 35, "merge_commit_sha": "b" * 40, "head_sha": "a" * 40,
            "title": "Fix scope", "merged_at": "2026-12-30T00:00:00Z",
        }]
        commits = [{"sha": "a" * 40, "parents": [], "subject": "feature with regression coverage", "touches_tests": True}]
        references = consolidate(commits, prs)
        identities = {(item["kind"], tuple(item["commits"])) for item in references}
        self.assertIn(("pull_request", ("b" * 40,)), identities)
        self.assertIn(("regression_test", ("a" * 40,)), identities)
        self.assertIn(("commit", ("a" * 40,)), identities)
        self.assertEqual(len(identities), len(references))
        self.assertTrue(all(item["classification"] == "unreviewed" for item in references))

    def test_unreviewed_reference_fails_validation(self):
        with self.assertRaises(ValueError):
            validate_references([reference(classification="unreviewed")], bugs())

    def test_non_defect_requires_reason(self):
        with self.assertRaises(ValueError):
            validate_references([reference(classification="non_defect", canonical_bug_id="", reason="")], bugs())

    def test_valid_originating_reference_passes(self):
        validate_references([reference()], bugs())

    def test_unknown_canonical_bug_fails(self):
        with self.assertRaises(ValueError):
            validate_references([reference(canonical_bug_id="BUG-9999")], bugs())

    def test_repository_inventory_is_fully_classified(self):
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            [sys.executable, "verification/validate_references.py", "--references", "verification/reference-inventory.json", "--bugs", "verification/bug-ledger.json"],
            cwd=root, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.payload


def pull(number, merged=True):
    return {
        "number": number,
        "merge_commit_sha": f"{number + 1000:040x}",
        "head": {"sha": f"{number:040x}"},
        "title": f"Synthetic PR {number}",
        "merged_at": "2026-12-30T00:00:00Z" if merged else None,
        "private_field": "must not persist",
    }


class PullHistoryTests(unittest.TestCase):
    def test_paginates_and_sanitizes_merged_pulls_offline(self):
        calls = []

        def opener(request, timeout):
            calls.append((request.full_url, timeout))
            page = int(parse_qs(urlparse(request.full_url).query)["page"][0])
            return FakeResponse([pull(number, number == 1) for number in range(1, 101)] if page == 1 else [pull(101)])

        values = fetch_merged_prs(opener, owner="octo", repo="repo")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(timeout == 15 for _, timeout in calls))
        self.assertEqual([item["number"] for item in values], [1, 101])
        self.assertTrue(all(set(item) == {"number", "merge_commit_sha", "head_sha", "title", "merged_at"} for item in values))


if __name__ == "__main__":
    unittest.main()
