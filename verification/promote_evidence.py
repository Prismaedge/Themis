from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent


def contained(value: str) -> bool:
    path = Path(value)
    return bool(value) and not path.is_absolute() and ".." not in path.parts and "\\" not in value


def valid_e3(invariant: dict) -> bool:
    proofs = invariant.get("proof_artifacts")
    evidence = invariant.get("execution_evidence")
    if not isinstance(proofs, list) or not proofs or not isinstance(evidence, list):
        return False
    for proof in proofs:
        if not isinstance(proof, str) or not contained(proof):
            return False
        matches = [item for item in evidence if isinstance(item, dict) and item.get("artifact") == proof]
        if not matches:
            return False
        path = REPO / proof
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            return False
        for item in matches:
            if item.get("sha256") != digest or not item.get("command") or not item.get("budget") or not item.get("environment"):
                return False
    return True


def achieved_level(invariant: dict, report: dict) -> str:
    passed = set(report.get("passed_tests", []))
    missing = [name for name in invariant.get("property_tests", []) if name not in passed]
    if missing:
        raise ValueError(f"{invariant.get('invariant_id', 'invariant')}: registered properties did not pass: {','.join(missing)}")
    target = invariant.get("assurance_target")
    if target == "E0":
        return "E0"
    if target == "E1":
        return "E1"
    if target == "E2":
        domain = invariant.get("finite_domain")
        if not isinstance(domain, dict) or not isinstance(domain.get("description"), str) or not domain["description"].strip() or not domain.get("values"):
            raise ValueError("E2 requires a published nonempty finite domain")
        return "E2"
    if target in {"E3", "E4"}:
        return "E3" if valid_e3(invariant) else "E1"
    raise ValueError(f"unsupported assurance target: {target}")


def promote_document(document: dict, report: dict) -> None:
    execution = {
        "command": report["command"], "artifact": "", "sha256": "",
        "budget": report["budget"], "environment": report["environment"],
    }
    for invariant in document["invariants"]:
        achieved = achieved_level(invariant, report)
        proof_evidence = []
        if achieved == "E3":
            proof_evidence = [dict(item) for item in invariant.get("execution_evidence", []) if isinstance(item, dict) and item.get("artifact")]
        invariant["assurance_achieved"] = achieved
        invariant["execution_evidence"] = [] if achieved == "E0" else [dict(execution), *proof_evidence]


def check_document(document: dict, report: dict) -> None:
    for invariant in document["invariants"]:
        expected = achieved_level(invariant, report)
        actual = invariant.get("assurance_achieved")
        if actual != expected:
            raise ValueError(f"{invariant.get('invariant_id', 'invariant')}: achieved assurance {actual} does not match executed evidence {expected}")
        if expected != "E0" and not any(
            isinstance(item, dict) and not item.get("artifact")
            and item.get("command") == report["command"] and item.get("budget") == report["budget"]
            and item.get("environment") == report["environment"]
            for item in invariant.get("execution_evidence", [])
        ):
            raise ValueError(f"{invariant.get('invariant_id', 'invariant')}: execution evidence does not match the current report")


def load_report(path: Path) -> dict:
    report = json.loads(path.read_text(encoding="utf-8"))
    fields = {"schema_version", "source_commit", "source_fingerprint", "environment", "command", "budget", "passed_tests"}
    if not isinstance(report, dict) or set(report) != fields:
        raise ValueError("invalid evidence report fields")
    if report["schema_version"] != "assurance-evidence-v1" or not re.fullmatch(r"[0-9a-f]{40}", report["source_commit"]):
        raise ValueError("invalid evidence report identity")
    if not re.fullmatch(r"[0-9a-f]{64}", report["source_fingerprint"]):
        raise ValueError("invalid source fingerprint")
    if report["command"] != "go test -count=1 -json ./themis" or report["environment"] != "go-test-json-v1" or not report["budget"].strip():
        raise ValueError("unsupported evidence execution contract")
    tests = report["passed_tests"]
    if not isinstance(tests, list) or any(not isinstance(item, str) or not item for item in tests) or len(set(tests)) != len(tests):
        raise ValueError("invalid passed-test identities")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--registry", type=Path, default=ROOT / "invariant-registry.json")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    report_path = args.report if args.report.is_absolute() else REPO / args.report
    report = load_report(report_path)
    registry_path = args.registry if args.registry.is_absolute() else REPO / args.registry
    document = json.loads(registry_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {"invariants"} or not isinstance(document["invariants"], list):
        raise ValueError("invalid invariant registry")
    if args.check:
        check_document(document, report)
        print(json.dumps({"checked_invariants": len(document["invariants"])}))
        return 0
    promote_document(document, report)
    check_document(document, report)
    registry_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    counts = Counter(item["assurance_achieved"] for item in document["invariants"])
    print(json.dumps({"assurance_achieved": dict(sorted(counts.items()))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
