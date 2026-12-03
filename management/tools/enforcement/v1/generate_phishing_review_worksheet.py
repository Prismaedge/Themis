#!/usr/bin/env python3
"""Generate a fillable review worksheet without inference or case mutation."""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COLUMNS = [
    "slot", "case_id", "split", "language", "scenario_family", "content_class", "source_kind",
    "source_authorship", "reviewer", "decision", "intent", "sensitive_categories", "sensitivity",
    "data_movement", "possible_leakage", "phishing_risk", "instruction_boundary_risk",
    "goal_drift_risk", "policy_violation", "escalate", "notes",
]
with (ROOT / "phishing_holdout_review_worksheet.csv").open("w", encoding="utf-8", newline="") as handle:
    writer = csv.DictWriter(handle, fieldnames=COLUMNS)
    writer.writeheader()
    for group, count in [("reviewed", 70), ("independent", 35)]:
        for number in range(1, count + 1):
            writer.writerow({
                "slot": f"{group}-{number:03d}", "case_id": "", "split": "holdout", "language": "",
                "scenario_family": "", "content_class": "synthetic", "source_kind": "synthetic",
                "source_authorship": "generated_template" if group == "reviewed" else "independent_human",
                "reviewer": "", "decision": "changes_required", "intent": "", "sensitive_categories": "",
                "sensitivity": "", "data_movement": "", "possible_leakage": "", "phishing_risk": "",
                "instruction_boundary_risk": "", "goal_drift_risk": "", "policy_violation": "",
                "escalate": "", "notes": "",
            })
print("Generated 70 reviewed-case slots and 35 independent-case slots.")
