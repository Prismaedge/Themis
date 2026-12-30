from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
AGENT = REPO / "agent"
COMMAND = "go test -count=1 -json ./themis"
BUDGET = "checked-in deterministic generated and exhaustive tests"
ENVIRONMENT = "go-test-json-v1"


def command_value(value: str, *, posix: bool | None = None) -> list[str]:
    if posix is None:
        posix = os.name != "nt"
    command = shlex.split(value, posix=posix)
    if not command:
        raise ValueError("Go command must not be empty")
    return command


def parse_go_test_events(output: str) -> list[str]:
    passed = set()
    for line in output.splitlines():
        if not line.strip().startswith("{"):
            continue
        event = json.loads(line)
        if event.get("Action") == "pass" and isinstance(event.get("Test"), str) and event["Test"]:
            passed.add(event["Test"])
    return sorted(passed)


def source_fingerprint(root: Path) -> str:
    root = Path(root)
    files = sorted((root / "agent").rglob("*.go"), key=lambda path: path.relative_to(root).as_posix())
    files.append(root / "verification" / "invariant-registry.json")
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def git_head() -> str:
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--go-command", default=os.environ.get("GO_COMMAND", "go"))
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 600:
        raise ValueError("timeout must be between 1 and 600 seconds")
    go_command = command_value(args.go_command)
    try:
        result = subprocess.run(
            go_command + ["test", "-count=1", "-json", "./themis"],
            cwd=AGENT, capture_output=True, timeout=args.timeout,
        )
    except subprocess.TimeoutExpired as error:
        output = ((error.stdout or b"") + (error.stderr or b"")).decode("utf-8", errors="replace")
        print(output[-2000:], file=sys.stderr)
        raise ValueError("Go evidence execution timed out") from None
    output = (result.stdout + result.stderr).decode("utf-8", errors="replace")
    if result.returncode != 0:
        print(output[-2000:], file=sys.stderr)
        raise ValueError("Go evidence execution failed")
    report = {
        "schema_version": "assurance-evidence-v1",
        "source_commit": git_head(),
        "source_fingerprint": source_fingerprint(REPO),
        "environment": ENVIRONMENT,
        "command": COMMAND,
        "budget": BUDGET,
        "passed_tests": parse_go_test_events(result.stdout.decode("utf-8", errors="strict")),
    }
    output_path = args.output if args.output.is_absolute() else REPO / args.output
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(json.dumps({"passed_tests": len(report["passed_tests"]), "source_fingerprint": report["source_fingerprint"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
