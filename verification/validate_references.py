from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

COMMIT = re.compile(r"^[0-9a-f]{40}$")
BUG_ID = re.compile(r"^BUG-[0-9]{4}$")
KINDS = {"commit", "pull_request", "regression_test"}
CLASSES = {"unreviewed", "originating_fix", "duplicate", "non_defect"}
FIELDS = {"reference_id", "kind", "commits", "pr_number", "subject", "classification", "canonical_bug_id", "reason"}


def validate_references(references: list[dict], bugs: list[dict]) -> None:
    errors = []
    bug_records = {bug.get("bug_id"): bug for bug in bugs if isinstance(bug, dict)}
    identities, pairs = set(), set()
    for index, item in enumerate(references):
        path = f"references[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{path}: must be an object")
            continue
        missing, unknown = FIELDS - set(item), set(item) - FIELDS
        if missing or unknown:
            errors.append(f"{path}: missing={sorted(missing)} unknown={sorted(unknown)}")
        reference_id, kind = item.get("reference_id"), item.get("kind")
        if not isinstance(reference_id, str) or not reference_id:
            errors.append(path + ".reference_id: must be nonempty")
        elif reference_id in identities:
            errors.append(path + ".reference_id: duplicate reference ID")
        identities.add(reference_id)
        if kind not in KINDS:
            errors.append(path + ".kind: unsupported kind")
        commits = item.get("commits")
        if not isinstance(commits, list) or not commits or any(not isinstance(value, str) or not COMMIT.fullmatch(value) for value in commits):
            errors.append(path + ".commits: must contain 40-hex commit IDs")
            commits = []
        if len(set(commits)) != len(commits):
            errors.append(path + ".commits: duplicate commit")
        pair = (kind, tuple(commits))
        if pair in pairs:
            errors.append(path + ": duplicate kind/commit reference")
        pairs.add(pair)
        pr_number = item.get("pr_number")
        if kind == "pull_request":
            if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number < 1:
                errors.append(path + ".pr_number: pull references require a positive integer")
        elif pr_number is not None:
            errors.append(path + ".pr_number: non-PR references require null")
        expected_id = f"{kind}:{pr_number if kind == 'pull_request' else commits[0] if len(commits) == 1 else 'invalid'}"
        if reference_id != expected_id:
            errors.append(path + ".reference_id: does not match kind and identity")
        subject = item.get("subject")
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 500:
            errors.append(path + ".subject: must be nonempty and at most 500 characters")
        classification = item.get("classification")
        if classification not in CLASSES:
            errors.append(path + ".classification: unsupported classification")
        if classification == "unreviewed":
            errors.append(path + ".classification: reference requires review")
        canonical = item.get("canonical_bug_id")
        if not isinstance(canonical, str) or canonical and not BUG_ID.fullmatch(canonical):
            errors.append(path + ".canonical_bug_id: invalid bug identity")
            canonical = ""
        record = bug_records.get(canonical)
        reason = item.get("reason")
        if not isinstance(reason, str):
            errors.append(path + ".reason: must be a string")
            reason = ""
        if classification in {"originating_fix", "duplicate"}:
            if not record:
                errors.append(path + ".canonical_bug_id: unknown canonical bug")
        if classification == "originating_fix" and record:
            if record.get("duplicate_of"):
                errors.append(path + ".canonical_bug_id: originating fixes require a non-duplicate bug")
            known_commits = set(record.get("fix_commits", [])) | set(record.get("merge_commits", []))
            if not known_commits.intersection(commits) and kind != "regression_test":
                errors.append(path + ".commits: fix reference is absent from the canonical bug")
            if not known_commits.intersection(commits) and not reason.strip():
                errors.append(path + ".reason: separate test references require a mapping reason")
        if classification in {"duplicate", "non_defect"} and not reason.strip():
            errors.append(path + ".reason: duplicate and non-defect references require a reason")
        if classification == "non_defect" and canonical:
            errors.append(path + ".canonical_bug_id: non-defect references cannot map to a bug")
    if errors:
        for message in errors[:25]:
            print(message, file=sys.stderr)
        if len(errors) > 25:
            print("reference error output capped at 25 entries", file=sys.stderr)
        raise ValueError(f"reference validation failed with {len(errors)} error(s)")


def load(path: Path, key: str) -> list[dict]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {key} or not isinstance(value[key], list):
        raise ValueError(f"{path} must contain only a {key} array")
    return value[key]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--references", type=Path, required=True)
    parser.add_argument("--bugs", type=Path, required=True)
    args = parser.parse_args()
    references = load(args.references, "references")
    bugs = load(args.bugs, "bugs")
    validate_references(references, bugs)
    print(f"validated references={len(references)} bugs={len(bugs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
