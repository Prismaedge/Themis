from __future__ import annotations

import argparse
import json
import os
import re
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


def fetch_merged_prs(opener=None, *, owner: str = "Prismaedge", repo: str = "Themis") -> list[dict]:
    if not NAME.fullmatch(owner) or not NAME.fullmatch(repo):
        raise ValueError("invalid repository identity")
    opener = opener or urllib.request.urlopen
    token = os.environ.get("GITHUB_TOKEN", "")
    headers = {"User-Agent": "themis-assurance-inventory", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    merged = []
    for page in range(1, 101):
        url = f"https://api.github.com/repos/{owner}/{repo}/pulls?state=closed&per_page=100&page={page}"
        request = urllib.request.Request(url, headers=headers)
        with opener(request, timeout=15) as response:
            items = json.load(response)
        if not isinstance(items, list):
            raise ValueError("GitHub pull response must be an array")
        for item in items:
            if not isinstance(item, dict) or item.get("merged_at") is None:
                continue
            number = item.get("number")
            merge_sha, head_sha = item.get("merge_commit_sha"), item.get("head", {}).get("sha")
            if not isinstance(number, int) or isinstance(number, bool) or number < 1:
                raise ValueError("invalid merged PR number")
            if not isinstance(merge_sha, str) or not COMMIT.fullmatch(merge_sha) or not isinstance(head_sha, str) or not COMMIT.fullmatch(head_sha):
                raise ValueError(f"invalid merged PR commit identity for #{number}")
            title = " ".join(str(item.get("title", "")).split())[:500]
            merged.append({
                "number": number, "merge_commit_sha": merge_sha, "head_sha": head_sha,
                "title": title, "merged_at": item["merged_at"],
            })
        if len(items) < 100:
            break
    else:
        raise ValueError("merged PR pagination exceeded its bound")
    return sorted(merged, key=lambda item: item["number"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--owner", default="Prismaedge")
    parser.add_argument("--repo", default="Themis")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output if args.output.is_absolute() else REPO / args.output
    values = fetch_merged_prs(owner=args.owner, repo=args.repo)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump({"pull_requests": values}, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(f"inventoried merged_prs={len(values)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
