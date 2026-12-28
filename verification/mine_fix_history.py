from __future__ import annotations

import argparse
import json
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASELINE_MARKER = "2c9a69d12f971f165b47fa2421f02a8be8379ec0"


def git(*arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments],
        cwd=REPO,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output if args.output.is_absolute() else REPO / args.output
    if output.exists():
        raise SystemExit("refusing to overwrite an existing bug ledger")
    baseline = (datetime.fromisoformat(git("show", "-s", "--format=%cI", BASELINE_MARKER).strip()) - timedelta(seconds=1)).isoformat()
    log = git(
        "log", "--all", "--date-order", f"--before={baseline}", "--format=%H%x09%P%x09%s",
        "--extended-regexp", "--regexp-ignore-case", "--grep=fix|bug|regression|defect",
    )
    rows = [line.split("\t", 2) for line in log.splitlines() if line.strip()]
    bugs = []
    for commit, parents_text, subject in reversed(rows):
        parents = parents_text.split()
        files = sorted(set(git("diff-tree", "--no-commit-id", "--name-only", "-r", commit).splitlines()))
        is_merge = len(parents) > 1
        bugs.append({
            "bug_id": "",
            "fix_commits": [commit],
            "merge_commits": [],
            "duplicate_of": "",
            "subsystem": "other",
            "source_files": files,
            "symptom": subject,
            "root_cause": "",
            "invariant_ids": [],
            "seed_tests": [],
            "status": "deferred" if is_merge else "discovered",
            "deferred_reason": "merge reference requires mapping to originating fix" if is_merge else "",
            "counterexample_artifacts": [],
        })
    for index, bug in enumerate(bugs, 1):
        bug["bug_id"] = f"BUG-{index:04d}"
    output.write_bytes((json.dumps({"bugs": bugs}, indent=2) + "\n").encode("utf-8"))
    print(f"inventoried {len(bugs)} historical fix references")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
