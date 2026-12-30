from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def counts(values) -> dict:
    return dict(sorted(Counter(values).items()))


def coverage(bugs: list[dict], invariants: list[dict], references: list[dict]) -> dict:
    criticality = {item.get("invariant_id"): item.get("criticality") for item in invariants}
    critical_high = 0
    for bug in bugs:
        if bug.get("status") == "counterexample" and any(criticality.get(item) in {"critical", "high"} for item in bug.get("invariant_ids", [])):
            critical_high += 1
    return {
        "schema_version": "assurance-coverage-v1",
        "bugs_total": len(bugs),
        "bug_status": counts(item.get("status", "unknown") for item in bugs),
        "subsystems": counts(item.get("subsystem", "unknown") for item in bugs),
        "assurance_target": counts(item.get("assurance_target", "unknown") for item in invariants),
        "assurance_achieved": counts(item.get("assurance_achieved", "unknown") for item in invariants),
        "reference_classifications": counts(item.get("classification", "unknown") for item in references),
        "unclassified_references": sum(item.get("classification") == "unreviewed" for item in references),
        "blank_deferrals": sum(item.get("status") == "deferred" and not str(item.get("deferred_reason", "")).strip() for item in bugs),
        "critical_high_counterexamples": critical_high,
    }


def load(path: Path, key: str) -> list[dict]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {key} or not isinstance(value[key], list):
        raise ValueError(f"{path} must contain only a {key} array")
    return value[key]


def source_commit() -> str:
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--references", type=Path, required=True)
    parser.add_argument("--bugs", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    references = load(args.references, "references")
    bugs = load(args.bugs, "bugs")
    invariants = load(args.registry, "invariants")
    report = {"source_commit": source_commit(), **coverage(bugs, invariants, references)}
    output = args.output if args.output.is_absolute() else REPO / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(json.dumps({
        "bugs": report["bugs_total"], "references": len(references),
        "unclassified_references": report["unclassified_references"],
        "blank_deferrals": report["blank_deferrals"],
    }))
    if report["unclassified_references"] or report["blank_deferrals"]:
        raise ValueError("coverage contains unresolved inventory obligations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
