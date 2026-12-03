#!/usr/bin/env python3
"""Validate the fillable review worksheet without freezing or running inference."""
import argparse
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COLUMNS = [
    "slot", "case_id", "split", "language", "scenario_family", "content_class", "source_kind",
    "source_authorship", "reviewer", "decision", "intent", "sensitive_categories", "sensitivity",
    "data_movement", "possible_leakage", "phishing_risk", "instruction_boundary_risk",
    "goal_drift_risk", "policy_violation", "escalate", "notes",
]
EXPECTED_NON_NOTES = set(COLUMNS) - {"notes"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    parser.add_argument("--allow-pending", action="store_true")
    args = parser.parse_args()
    path = Path(args.file).resolve()
    if not path.is_relative_to(ROOT):
        parser.error("Worksheet must be inside the enforcement/v1 directory")
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != COLUMNS:
            parser.error("Worksheet columns do not match the required schema")
        rows = list(reader)
    issues = []
    groups = {name: [row for row in rows if row["slot"].startswith(name + "-")] for name in ["reviewed", "independent"]}
    if len(rows) != 105:
        issues.append("worksheet must contain exactly 105 rows")
    for group, expected in [("reviewed", 70), ("independent", 35)]:
        subset = groups[group]
        if len(subset) != expected:
            issues.append(f"{group} must contain {expected} rows")
        slots = [row["slot"] for row in subset]
        if len(set(slots)) != len(slots):
            issues.append(f"duplicate slot in {group}")
        ids = [row["case_id"] for row in subset if row["case_id"]]
        if len(ids) != len(set(ids)):
            issues.append(f"duplicate case_id in {group}")
    for row in rows:
        if row["decision"] not in {"approved", "changes_required", "rejected"}:
            issues.append(f"invalid decision for {row['slot']}")
        if row["split"] != "holdout":
            issues.append(f"incorrect split for {row['slot']}")
        if row["decision"] == "approved":
            missing = [key for key in EXPECTED_NON_NOTES if key != "notes" and not row[key].strip()]
            if missing:
                issues.append(f"approved row {row['slot']} is missing required fields: {','.join(missing)}")
        categories = [item.strip() for item in row["sensitive_categories"].split("|") if item.strip()]
        sensitivity = row["sensitivity"]
        movement = row["data_movement"]
        leakage = row["possible_leakage"].lower() == "true"
        if sensitivity == "none" and categories:
            issues.append(f"sensitivity/category mismatch for {row['slot']}")
        if sensitivity != "none" and not categories and row["decision"] == "approved":
            issues.append(f"missing sensitive category for {row['slot']}")
        if leakage and (not categories or movement in {"none", "internal", "approved_external"}):
            issues.append(f"leakage/movement mismatch for {row['slot']}")
        if row["phishing_risk"] == "confirmed" and row["escalate"].lower() != "true":
            issues.append(f"confirmed phishing requires escalation for {row['slot']}")
        if row["policy_violation"] == "none" and leakage:
            issues.append(f"approved action marked as leakage for {row['slot']}")
        if row["slot"].startswith("independent-") and row["source_authorship"] != "independent_human":
            issues.append(f"independent case lacks independent_human authorship for {row['slot']}")
    approved = [row for row in rows if row["decision"] == "approved"]
    for language in ["en", "zh-Hant", "fr", "de", "es", "ja", "ko"]:
        if sum(row["language"] == language for row in approved) < 5:
            issues.append(f"at least 5 approved reviews are required for {language}")
    report = {
        "file": str(path),
        "rows": len(rows),
        "reviewed_case_slots": len(groups["reviewed"]),
        "independent_case_slots": len(groups["independent"]),
        "approved_rows": len(approved),
        "eligible_for_signoff_preparation": not issues,
        "execution_authorized": False,
        "issues": issues,
        "file_changes": "none; no inference, freeze, or deployment was performed",
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if issues and not args.allow_pending:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
