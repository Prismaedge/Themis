from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

COMMIT = re.compile(r"^[0-9a-f]{40}$")
BUG_ID = re.compile(r"^BUG-[0-9]{4}$")
INVARIANT_ID = re.compile(r"^INV-[A-Z]+-[0-9]{3}$")
SUBSYSTEMS = {"semantic", "event_envelope", "evidence_sink", "browser", "management", "url_verdict", "sic", "installer", "other"}
STATUSES = {"discovered", "specified", "implemented", "verified", "counterexample", "deferred"}
KINDS = {"round_trip", "validation", "privacy", "state_machine", "parity", "immutability", "resource_bound", "authorization"}
ASSURANCE = {"E0", "E1", "E2", "E3", "E4"}
CRITICALITY = {"critical", "high", "medium", "low"}
REVIEW = {"proposed", "approved", "rejected"}
BUG_FIELDS = {
    "bug_id", "fix_commits", "merge_commits", "duplicate_of", "subsystem", "source_files",
    "symptom", "root_cause", "invariant_ids", "seed_tests", "status", "deferred_reason",
    "counterexample_artifacts",
}
INVARIANT_FIELDS = {
    "invariant_id", "statement", "kind", "generator", "oracle", "assurance_target",
    "finite_domain", "property_tests", "proof_artifacts", "mutation_manifest", "criticality",
    "review_status", "source_evidence",
}


class Errors:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, path: str, message: str) -> None:
        if len(self.items) < 25:
            self.items.append(f"{path}: {message}")


def load_array(path: Path, key: str, errors: Errors) -> list[dict]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        errors.add(str(path), f"unable to read JSON ({type(error).__name__})")
        return []
    if not isinstance(value, dict) or set(value) != {key}:
        errors.add(str(path), f"top-level object must contain only {key!r}")
        return []
    if not isinstance(value[key], list):
        errors.add(str(path), f"{key} must be an array")
        return []
    result = []
    for index, item in enumerate(value[key]):
        if not isinstance(item, dict):
            errors.add(f"{key}[{index}]", "entry must be an object")
        else:
            result.append(item)
    return result


def string_list(value, path: str, errors: Errors, *, unique: bool = True, minimum: int = 0) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        errors.add(path, "must be an array of strings")
        return []
    if len(value) < minimum:
        errors.add(path, f"must contain at least {minimum} item(s)")
    if unique and len(set(value)) != len(value):
        errors.add(path, "must not contain duplicates")
    return value


def exact_fields(item: dict, fields: set[str], path: str, errors: Errors) -> None:
    missing = fields - set(item)
    unknown = set(item) - fields
    if missing:
        errors.add(path, "missing required fields: " + ",".join(sorted(missing)))
    if unknown:
        errors.add(path, "unknown fields: " + ",".join(sorted(unknown)))


def validate_bugs(bugs: list[dict], invariant_reviews: dict[str, str], errors: Errors) -> None:
    ids: set[str] = set()
    for index, bug in enumerate(bugs):
        path = f"bugs[{index}]"
        exact_fields(bug, BUG_FIELDS, path, errors)
        bug_id = bug.get("bug_id")
        if not isinstance(bug_id, str) or not BUG_ID.fullmatch(bug_id):
            errors.add(path + ".bug_id", "must match BUG-0000")
            bug_id = ""
        if bug_id in ids:
            errors.add(path + ".bug_id", "duplicate bug ID")
        ids.add(bug_id)
    for index, bug in enumerate(bugs):
        path = f"bugs[{index}]"
        bug_id = bug.get("bug_id", "")
        for field in ("fix_commits", "merge_commits"):
            commits = string_list(bug.get(field), f"{path}.{field}", errors, minimum=1 if field == "fix_commits" else 0)
            for commit in commits:
                if not COMMIT.fullmatch(commit):
                    errors.add(f"{path}.{field}", "commit IDs must be 40 lowercase hex characters")
        duplicate = bug.get("duplicate_of")
        if not isinstance(duplicate, str) or (duplicate and (duplicate not in ids or duplicate == bug_id)):
            errors.add(path + ".duplicate_of", "must be empty or reference another known bug ID")
        if bug.get("subsystem") not in SUBSYSTEMS:
            errors.add(path + ".subsystem", "unsupported subsystem")
        if bug.get("status") not in STATUSES:
            errors.add(path + ".status", "unsupported status")
        string_list(bug.get("source_files"), path + ".source_files", errors)
        if not isinstance(bug.get("symptom"), str) or not bug.get("symptom", "").strip():
            errors.add(path + ".symptom", "must be nonempty")
        root_cause = bug.get("root_cause")
        if not isinstance(root_cause, str) or (bug.get("status") != "discovered" and not root_cause.strip()):
            errors.add(path + ".root_cause", "must be nonempty outside discovery")
        deferred_reason = bug.get("deferred_reason")
        if not isinstance(deferred_reason, str):
            errors.add(path + ".deferred_reason", "must be a string")
        elif bug.get("status") == "deferred" and not deferred_reason.strip():
            errors.add(path + ".deferred_reason", "deferred bugs require a reason")
        invariant_ids = string_list(bug.get("invariant_ids"), path + ".invariant_ids", errors)
        for invariant_id in invariant_ids:
            if invariant_id not in invariant_reviews:
                errors.add(path + ".invariant_ids", "references an unknown invariant")
        if bug.get("status") == "verified":
            if not invariant_ids:
                errors.add(path + ".invariant_ids", "verified bugs require generalized invariants")
            for invariant_id in invariant_ids:
                if invariant_reviews.get(invariant_id) != "approved":
                    errors.add(path + ".invariant_ids", "verified bugs require approved invariants")
        string_list(bug.get("seed_tests"), path + ".seed_tests", errors)
        string_list(bug.get("counterexample_artifacts"), path + ".counterexample_artifacts", errors)


def validate_invariants(invariants: list[dict], errors: Errors) -> dict[str, str]:
    reviews: dict[str, str] = {}
    for index, invariant in enumerate(invariants):
        path = f"invariants[{index}]"
        exact_fields(invariant, INVARIANT_FIELDS, path, errors)
        invariant_id = invariant.get("invariant_id")
        if not isinstance(invariant_id, str) or not INVARIANT_ID.fullmatch(invariant_id):
            errors.add(path + ".invariant_id", "must match INV-NAME-000")
            invariant_id = ""
        if invariant_id in reviews:
            errors.add(path + ".invariant_id", "duplicate invariant ID")
        reviews[invariant_id] = invariant.get("review_status", "")
        for field in ("statement", "generator", "oracle", "mutation_manifest"):
            if not isinstance(invariant.get(field), str) or not invariant.get(field, "").strip():
                errors.add(path + "." + field, "must be nonempty")
        if invariant.get("kind") not in KINDS:
            errors.add(path + ".kind", "unsupported kind")
        if invariant.get("assurance_target") not in ASSURANCE:
            errors.add(path + ".assurance_target", "unsupported assurance target")
        if invariant.get("criticality") not in CRITICALITY:
            errors.add(path + ".criticality", "unsupported criticality")
        if invariant.get("review_status") not in REVIEW:
            errors.add(path + ".review_status", "unsupported review status")
        domain = invariant.get("finite_domain")
        if invariant.get("assurance_target") == "E2":
            if not isinstance(domain, dict) or not isinstance(domain.get("description"), str) or not domain["description"].strip() or not domain.get("values"):
                errors.add(path + ".finite_domain", "E2 requires a description and nonempty values")
        elif domain is not None and not isinstance(domain, dict):
            errors.add(path + ".finite_domain", "must be null or an object")
        string_list(invariant.get("property_tests"), path + ".property_tests", errors)
        string_list(invariant.get("proof_artifacts"), path + ".proof_artifacts", errors)
        string_list(invariant.get("source_evidence"), path + ".source_evidence", errors, minimum=1)
    return reviews


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bugs", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    args = parser.parse_args()
    errors = Errors()
    invariants = load_array(args.registry, "invariants", errors)
    reviews = validate_invariants(invariants, errors)
    bugs = load_array(args.bugs, "bugs", errors)
    validate_bugs(bugs, reviews, errors)
    if errors.items:
        print("ledger validation failed", file=sys.stderr)
        for item in errors.items:
            print(item, file=sys.stderr)
        if len(errors.items) == 25:
            print("error output capped at 25 entries", file=sys.stderr)
        return 1
    print(f"validated bugs={len(bugs)} invariants={len(invariants)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
