from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIX = re.compile(r"fix|bug|regression|defect", re.IGNORECASE)


def make_reference(kind: str, commit: str, pr_number: int | None, subject: str) -> dict:
    identity = str(pr_number) if kind == "pull_request" else commit
    return {
        "reference_id": f"{kind}:{identity}", "kind": kind, "commits": [commit],
        "pr_number": pr_number, "subject": " ".join(subject.split())[:500],
        "classification": "unreviewed", "canonical_bug_id": "", "reason": "",
    }


def consolidate(commits: list[dict], prs: list[dict]) -> list[dict]:
    pr_heads = {item["head_sha"] for item in prs}
    pr_merges = {item["merge_commit_sha"] for item in prs}
    references = {}
    for commit in commits:
        sha = commit["sha"]
        if FIX.search(commit["subject"]) or sha in pr_heads or sha in pr_merges:
            item = make_reference("commit", sha, None, commit["subject"])
            references[(item["kind"], tuple(item["commits"]))] = item
        if commit.get("touches_tests"):
            item = make_reference("regression_test", sha, None, commit["subject"])
            references[(item["kind"], tuple(item["commits"]))] = item
    for pr in prs:
        item = make_reference("pull_request", pr["merge_commit_sha"], pr["number"], pr["title"])
        references[(item["kind"], tuple(item["commits"]))] = item
    return sorted(references.values(), key=lambda item: (item["kind"], item["reference_id"]))


def git(*arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments], cwd=REPO, check=True, capture_output=True,
        text=True, encoding="utf-8",
    )
    return result.stdout


def repository_commits() -> list[dict]:
    log = git("log", "--all", "--format=%H%x09%P%x09%s")
    test_commits = set(git(
        "log", "--all", "--format=%H", "--",
        ":(glob)**/*_test.go", ":(glob)**/*test.mjs", ":(glob)**/*test.ps1",
    ).splitlines())
    commits = []
    for line in log.splitlines():
        if not line.strip():
            continue
        sha, parents, subject = line.split("\t", 2)
        commits.append({
            "sha": sha, "parents": parents.split(), "subject": subject,
            "touches_tests": sha in test_commits,
        })
    return commits


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prs_path = args.prs if args.prs.is_absolute() else REPO / args.prs
    document = json.loads(prs_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {"pull_requests"} or not isinstance(document["pull_requests"], list):
        raise ValueError("merged PR document must contain only a pull_requests array")
    references = consolidate(repository_commits(), document["pull_requests"])
    output = args.output if args.output.is_absolute() else REPO / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump({"references": references}, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(f"inventoried references={len(references)} merged_prs={len(document['pull_requests'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
