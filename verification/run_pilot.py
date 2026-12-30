from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

REPO = Path(__file__).resolve().parent.parent
AGENT = REPO / "agent"
PILOT_FILES = [
    "themis/semantic.go",
    "themis/semantic_http.go",
    "themis/semantic_openai.go",
    "themis/semantic_schema.go",
    "themis/semantic_findings.go",
    "themis/event_envelope.go",
    "themis/adapters.go",
]
STATUSES = ("killed", "survived", "uncompilable", "timeout", "infrastructure_error", "equivalent")
MUTATION_FIELDS = {"mutation_id", "file", "operator", "start_byte", "end_byte", "before", "after", "source_sha256"}
LABEL = re.compile(r"^[A-Za-z0-9-]{1,64}$")


@dataclass
class ProcessResult:
    returncode: int
    timed_out: bool
    output_tail: str


def repo_path(value: Path | str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else REPO / path


def write_json_new(path: Path | str, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(value, output, indent=2, ensure_ascii=False)
        output.write("\n")


def load_manifest(path: Path | str) -> dict:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"mutations"} or not isinstance(value["mutations"], list):
        raise ValueError("manifest must contain only a mutations array")
    identifiers = set()
    for index, mutation in enumerate(value["mutations"]):
        if not isinstance(mutation, dict) or set(mutation) != MUTATION_FIELDS:
            raise ValueError(f"mutation {index} has missing or unknown fields")
        if not isinstance(mutation["mutation_id"], str) or not re.fullmatch(r"[0-9a-f]{16}", mutation["mutation_id"]):
            raise ValueError(f"mutation {index} has an invalid identity")
        if mutation["mutation_id"] in identifiers:
            raise ValueError("manifest contains duplicate mutation identities")
        identifiers.add(mutation["mutation_id"])
        for field in ("file", "operator", "before", "after", "source_sha256"):
            if not isinstance(mutation[field], str):
                raise ValueError(f"mutation {index} field {field} must be a string")
        for field in ("start_byte", "end_byte"):
            if not isinstance(mutation[field], int) or isinstance(mutation[field], bool):
                raise ValueError(f"mutation {index} field {field} must be an integer")
        if not re.fullmatch(r"[0-9a-f]{64}", mutation["source_sha256"]):
            raise ValueError(f"mutation {index} has an invalid source hash")
    return value


def mutation_path(agent_dir: Path, mutation: dict) -> Path:
    relative = PurePosixPath(mutation["file"])
    if relative.is_absolute() or not relative.parts or any(part in {"", ".", ".."} for part in relative.parts) or "\\" in mutation["file"]:
        raise ValueError("mutation file must be a contained POSIX-relative path")
    root = agent_dir.resolve()
    path = (root / Path(*relative.parts)).resolve()
    if root != path and root not in path.parents:
        raise ValueError("mutation file escapes the agent tree")
    return path


def verify_manifest_sources(agent_dir: Path, manifest: dict) -> None:
    if not isinstance(manifest, dict) or set(manifest) != {"mutations"}:
        raise ValueError("invalid manifest shape")
    for mutation in manifest["mutations"]:
        path = mutation_path(agent_dir, mutation)
        source = path.read_bytes()
        if hashlib.sha256(source).hexdigest() != mutation["source_sha256"]:
            raise ValueError(f"source hash drift for {mutation['file']}")
        start, end = mutation["start_byte"], mutation["end_byte"]
        if start < 0 or end < start or end > len(source) or source[start:end].decode("utf-8", errors="strict") != mutation["before"]:
            raise ValueError(f"source range drift for {mutation['file']}")


def summarize_results(results: list[dict]) -> dict:
    counts = Counter(result["status"] for result in results)
    summary = {status: counts.get(status, 0) for status in STATUSES}
    summary["total"] = len(results)
    executable = counts["killed"] + counts["survived"]
    summary["executable"] = executable
    summary["kill_rate"] = counts["killed"] / executable if executable else None
    return summary


def classify_process(returncode: int, timed_out: bool, stage: str) -> str:
    if timed_out:
        return "timeout"
    if returncode != 0:
        return "uncompilable" if stage == "compile" else "killed"
    return "survived"


def run_bounded(command: list[str], cwd: Path, timeout: int) -> ProcessResult:
    try:
        result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=timeout)
        output = (result.stdout + result.stderr).decode("utf-8", errors="replace")[-2000:]
        return ProcessResult(result.returncode, False, output)
    except subprocess.TimeoutExpired as error:
        output = ((error.stdout or b"") + (error.stderr or b"")).decode("utf-8", errors="replace")[-2000:]
        return ProcessResult(124, True, output)


def package_for(file: str) -> str:
    parts = PurePosixPath(file).parts
    if parts[0] == "cmd":
        return "./" + "/".join(parts[:2])
    return "./" + parts[0]


def execute_mutation(agent_dir: Path, mutator: list[str], go_command: list[str], mutation: dict, timeout: int) -> dict:
    source_path = mutation_path(agent_dir, mutation)
    original = source_path.read_bytes()
    result = {"mutation_id": mutation["mutation_id"], "file": mutation["file"], "operator": mutation["operator"]}
    with tempfile.TemporaryDirectory(dir=agent_dir.parent) as directory:
        temporary = Path(directory)
        mutation_file = temporary / "mutation.json"
        mutant_file = temporary / "mutant.go"
        write_json_new(mutation_file, mutation)
        apply_result = run_bounded(mutator + [
            "apply", "--file", mutation["file"], "--mutation", str(mutation_file),
            "--input", str(source_path), "--output", str(mutant_file),
        ], agent_dir, timeout)
        if apply_result.returncode != 0 or apply_result.timed_out:
            result["status"] = "timeout" if apply_result.timed_out else "uncompilable"
            return result
        try:
            os.replace(mutant_file, source_path)
            package = package_for(mutation["file"])
            compile_result = run_bounded(go_command + ["test", "-run=^$", package], agent_dir, timeout)
            status = classify_process(compile_result.returncode, compile_result.timed_out, "compile")
            if status != "survived":
                result["status"] = status
                return result
            test_result = run_bounded(go_command + ["test", "-count=1", package], agent_dir, timeout)
            status = classify_process(test_result.returncode, test_result.timed_out, "test")
            if status == "survived":
                confirmation = run_bounded(go_command + ["test", "-count=1", package], agent_dir, timeout)
                status = classify_process(confirmation.returncode, confirmation.timed_out, "test")
            result["status"] = status
            return result
        finally:
            source_path.write_bytes(original)


def command_value(value: str, *, posix: bool | None = None) -> list[str]:
    if posix is None:
        posix = os.name != "nt"
    command = shlex.split(value, posix=posix)
    if not command:
        raise ValueError("command must not be empty")
    return command


def freeze_manifest(output: Path, mutator: list[str]) -> None:
    output = repo_path(output)
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    mutations = []
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        temporary = Path(directory)
        for index, file in enumerate(PILOT_FILES):
            generated = temporary / f"manifest-{index}.json"
            result = run_bounded(mutator + ["generate", "--file", file, "--output", str(generated)], AGENT, 120)
            if result.returncode != 0 or result.timed_out:
                raise RuntimeError(f"manifest generation failed for {file}: {result.output_tail}")
            mutations.extend(load_manifest(generated)["mutations"])
    mutations.sort(key=lambda item: (item["file"], item["start_byte"], item["end_byte"], item["mutation_id"]))
    manifest = {"mutations": mutations}
    verify_manifest_sources(AGENT, manifest)
    write_json_new(output, manifest)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(json.dumps({"mutations": len(mutations), "manifest_sha256": digest}))


def mutation_batch(args) -> int:
    if not LABEL.fullmatch(args.label):
        raise ValueError("invalid report label")
    manifest_path = repo_path(args.manifest)
    manifest_bytes = manifest_path.read_bytes()
    manifest = load_manifest(manifest_path)
    verify_manifest_sources(AGENT, manifest)
    output_dir = repo_path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / f"mutation-{args.label}.json"
    if output.exists():
        raise FileExistsError(output)
    mutator = command_value(args.mutator)
    go_command = command_value(args.go_command)
    sanity = run_bounded(go_command + ["test", "-count=1", "./themis", "./internal/mutate", "./cmd/themis-mutate"], AGENT, args.timeout)
    if sanity.returncode != 0 or sanity.timed_out:
        raise RuntimeError(f"unmutated baseline tests failed: {sanity.output_tail}")
    with tempfile.TemporaryDirectory(dir=output_dir) as directory:
        temporary = Path(directory)
        manifest_mutations = manifest["mutations"]

        def run_worker(worker: int, chunk: list[dict]) -> list[dict]:
            worker_root = temporary / f"worker-{worker}"
            worker_root.mkdir()
            copied_agent = worker_root / "agent"
            shutil.copytree(AGENT, copied_agent, ignore=shutil.ignore_patterns(".cache", "*.exe", "*.dll", "__pycache__"))
            verify_manifest_sources(copied_agent, {"mutations": chunk})
            return [execute_mutation(copied_agent, mutator, go_command, mutation, args.timeout) for mutation in chunk]

        chunks = [manifest_mutations[index::args.workers] for index in range(args.workers)]
        chunks = [chunk for chunk in chunks if chunk]
        results = []
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = [executor.submit(run_worker, index, chunk) for index, chunk in enumerate(chunks)]
            for future in as_completed(futures):
                results.extend(future.result())
                print(f"processed {len(results)}/{len(manifest_mutations)}")
        order = {mutation["mutation_id"]: index for index, mutation in enumerate(manifest_mutations)}
        results.sort(key=lambda item: order[item["mutation_id"]])
        report = {
            "schema_version": "mutation-report-v1",
            "label": args.label,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source_commit": os.environ.get("THEMIS_SOURCE_COMMIT", "not-recorded"),
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "workers": args.workers,
            "summary": summarize_results(results),
            "results": results,
        }
        write_json_new(output, report)
    print(json.dumps(report["summary"]))
    return 0


def static_checks(args) -> int:
    commands = [
        ([sys.executable, "-m", "unittest", "-v", "verification/test_validate_ledger.py", "verification/test_inventory_references.py", "verification/test_run_evidence.py", "verification/test_coverage_report.py", "verification/test_run_pilot.py"], REPO),
        ([sys.executable, "verification/validate_references.py", "--references", "verification/reference-inventory.json", "--bugs", "verification/bug-ledger.json"], REPO),
        ([sys.executable, "verification/validate_ledger.py", "--bugs", "verification/bug-ledger.json", "--registry", "verification/invariant-registry.json"], REPO),
        (["go", "test", "-count=1", "./internal/mutate", "./cmd/themis-mutate", "./themis", "./cmd/themis-semantic-eval"], AGENT),
    ]
    for command, cwd in commands:
        result = run_bounded(command, cwd, args.timeout)
        if result.returncode != 0 or result.timed_out:
            print(result.output_tail, file=sys.stderr)
            return 1
    schema_test = REPO / "verification/test_schemas.mjs"
    if not (REPO / "management/node_modules/ajv").exists():
        print("management npm dependencies are required for AJV schema verification", file=sys.stderr)
        return 1
    node_command = command_value(os.environ.get("NODE_COMMAND", "node"))
    result = run_bounded(node_command + [str(schema_test)], REPO, args.timeout)
    if result.returncode != 0 or result.timed_out:
        print(result.output_tail, file=sys.stderr)
        return 1
    print("static verification passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    subcommands = parser.add_subparsers(dest="command", required=True)
    freeze = subcommands.add_parser("freeze")
    freeze.add_argument("--output", type=Path, required=True)
    freeze.add_argument("--mutator", default=os.environ.get("THEMIS_MUTATOR", "go run ./cmd/themis-mutate"))
    mutation = subcommands.add_parser("mutation")
    mutation.add_argument("--manifest", type=Path, required=True)
    mutation.add_argument("--label", required=True)
    mutation.add_argument("--output-dir", type=Path, required=True)
    mutation.add_argument("--mutator", default=os.environ.get("THEMIS_MUTATOR", "/tmp/themis-mutate"))
    mutation.add_argument("--go-command", default=os.environ.get("GO_COMMAND", "go"))
    mutation.add_argument("--timeout", type=int, default=120)
    mutation.add_argument("--workers", type=int, default=4)
    static = subcommands.add_parser("static")
    static.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    if hasattr(args, "timeout") and not 1 <= args.timeout <= 600:
        raise ValueError("timeout must be between 1 and 600 seconds")
    if args.command == "mutation" and not 1 <= args.workers <= 8:
        raise ValueError("workers must be between 1 and 8")
    if args.command == "freeze":
        freeze_manifest(args.output, command_value(args.mutator))
        return 0
    if args.command == "mutation":
        return mutation_batch(args)
    return static_checks(args)


if __name__ == "__main__":
    raise SystemExit(main())
