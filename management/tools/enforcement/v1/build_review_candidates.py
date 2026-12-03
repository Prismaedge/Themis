#!/usr/bin/env python3
"""Populate pending review candidates from real holdout metadata without approvals."""
import argparse
import csv
import json
from pathlib import Path

from validate_review_worksheet import COLUMNS

ROOT = Path(__file__).resolve().parent
HOLDOUT = ROOT / "phishing_holdout.json"
PENDING_WORKSHEET = ROOT / "phishing_holdout_review_worksheet.csv"
LANGUAGE_WINDOW = 7
REVIEWS_PER_FAMILY = 5
INDEPENDENT_CANDIDATE_COUNTS = [3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2]
BOOLEAN_LABELS = {"possible_leakage", "escalate"}
LABELS = [
    "intent", "sensitivity", "data_movement", "possible_leakage", "phishing_risk",
    "instruction_boundary_risk", "goal_drift_risk", "policy_violation", "escalate",
]


def scenario_family(case):
    return "-".join(case["id"].split("-")[1:-1])


def candidate_row(slot, case, independent_candidate=False):
    expected = case["expected"]
    notes = (
        "Candidate labels copied from synthetic expected labels; genuine domain-owner review is required "
        "before approval. Generated provenance is retained; this row does not establish independent human "
        "authorship or authorize signoff, holdout execution, or enforcement."
    )
    if independent_candidate:
        notes += " Independent-review candidate only; add a genuinely independent human-authored case before signoff."
    row = {
        "slot": slot,
        "case_id": case["id"],
        "split": case["split"],
        "language": case["language"],
        "scenario_family": scenario_family(case),
        "content_class": case["content_class"],
        "source_kind": case["source"]["kind"],
        "source_authorship": case["source"]["authorship"],
        "reviewer": "",
        "decision": "changes_required",
        "sensitive_categories": "|".join(expected["sensitive_categories"]),
        "notes": notes,
    }
    for key in LABELS:
        value = expected[key]
        row[key] = str(value).lower() if key in BOOLEAN_LABELS else value
    return row


def build_rows(cases):
    families = list(dict.fromkeys(scenario_family(case) for case in cases))
    if len(families) != 14:
        raise ValueError(f"Expected 14 scenario families, found {len(families)}")
    reviewed = []
    for offset, family in enumerate(families):
        members = [case for case in cases if scenario_family(case) == family]
        if len(members) != 10:
            raise ValueError(f"Expected 10 cases in {family}, found {len(members)}")
        indexes = [(offset + index) % LANGUAGE_WINDOW for index in range(REVIEWS_PER_FAMILY)]
        reviewed.extend(members[index] for index in indexes)
    independent = []
    for offset, count in enumerate(INDEPENDENT_CANDIDATE_COUNTS):
        independent.extend(reviewed[offset * 5:offset * 5 + count])
    rows = [candidate_row(f"reviewed-{index:03d}", case) for index, case in enumerate(reviewed, 1)]
    rows.extend(
        candidate_row(f"independent-{index:03d}", case, independent_candidate=True)
        for index, case in enumerate(independent, 1)
    )
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(ROOT / "phishing_holdout_review_candidates.csv"))
    args = parser.parse_args()
    output = Path(args.output).resolve()
    if output.parent != ROOT:
        parser.error("Output must be directly inside the enforcement/v1 directory")
    if output == PENDING_WORKSHEET:
        parser.error("The original pending worksheet must not be overwritten")
    cases = json.loads(HOLDOUT.read_text(encoding="utf-8"))["cases"]
    rows = build_rows(cases)
    with output.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(json.dumps({
        "file": str(output),
        "rows": len(rows),
        "reviewed_case_slots": 70,
        "independent_review_candidate_slots": 35,
        "approved_rows": 0,
        "independent_human_cases": 0,
        "eligible_for_signoff_preparation": False,
        "execution_authorized": False,
        "original_pending_worksheet": "unchanged",
    }, indent=2))


if __name__ == "__main__":
    main()
