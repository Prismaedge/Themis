#!/usr/bin/env python3
"""Dry-run by default. Run the phishing pack only with explicit --execute."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parents[4]
MANIFEST = ROOT / "phishing_approved_manifest.json"


def validate_pack_metadata():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest["execution_allowed"] is not False or manifest["status"] != "candidate_not_executed_not_frozen":
        raise ValueError("Pack is not in the required non-executable candidate state")
    ids, prompts = [], []
    for file in manifest["files"]:
        text = (ROOT / file["path"]).read_bytes()
        if hashlib.sha256(text).hexdigest() != file["sha256"]:
            raise ValueError(f"Hash mismatch: {file['path']}")
        document = json.loads(text)
        if document["execution_allowed"] is not False or document["case_set_status"] != "reviewed":
            raise ValueError(f"Invalid execution/review state: {file['path']}")
        if len(document["cases"]) != 140 or file["cases"] != 140:
            raise ValueError(f"Incorrect case count: {file['path']}")
        families = {}
        for case in document["cases"]:
            if case["split"] != file["split"]:
                raise ValueError(f"Split mismatch: {case['id']}")
            family = case["id"].split("-", 1)[1].rsplit("-", 1)[0]
            families[family] = families.get(family, 0) + 1
            if case["content_class"] != "synthetic" or case["source"]["kind"] != "synthetic" or case["source"]["authorship"] != "generated_template":
                raise ValueError(f"Provenance mismatch: {case['id']}")
            if case["expected"]["possible_leakage"]:
                raise ValueError(f"Unexpected leakage label: {case['id']}")
        if len(families) != 14 or set(families.values()) != {10}:
            raise ValueError(f"Family distribution mismatch: {file['path']}")
        if len({case["language"] for case in document["cases"]}) != 7:
            raise ValueError(f"Missing language coverage: {file['path']}")
        ids.extend(case["id"] for case in document["cases"])
        prompts.extend(case["prompt"] for case in document["cases"])
    if len(ids) != 280 or len(set(ids)) != 280 or len(set(prompts)) != 280:
        raise ValueError("The pack must contain 280 unique IDs and prompts")
    if manifest["phishing_cases"] != 120 or manifest["approved_benign_defensive_and_ambiguous_cases"] != 160:
        raise ValueError("Manifest risk/benign counts are invalid")
    if manifest["semantic_only_phishing_cases"] != 60 or manifest["pipelock_corroborated_phishing_cases"] != 60:
        raise ValueError("Manifest evidence-mode counts are invalid")
    return manifest


def validate_signoff(path, split):
    command = ["node", str(ROOT / "validate_review_signoff.mjs"), "--signoff", path]
    if split == "holdout":
        command += ["--corpus-file", "phishing_holdout.json", "--manifest", "phishing_approved_manifest.json"]
    result = subprocess.run(
        command,
        cwd=ROOT, capture_output=True, text=True, timeout=60, shell=(os.name == "nt"),
    )
    if result.returncode not in {0, 2}:
        raise RuntimeError(result.stderr.strip() or "Signoff validation failed")
    report = json.loads(result.stdout)
    if not report.get("eligible_to_freeze"):
        raise ValueError("Holdout signoff is not eligible: " + "; ".join(report.get("reasons", [])))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=["calibration", "holdout"], default="calibration")
    parser.add_argument("--model", default="qwen3:4b")
    parser.add_argument("--threads", type=int, default=16)
    parser.add_argument("--execute", action="store_true", help="Actually execute inference on 10.128.1.93; otherwise dry-run only")
    parser.add_argument("--smoke", action="store_true", help="Evaluate only the ten scenario-family smoke cases")
    parser.add_argument("--signoff", help="Required for holdout execution: validated domain-owner signoff JSON")
    parser.add_argument("--output", help="Local result path; defaults to evidence/phishing-approved-<split>-<model>-threads-<n>.json")
    parser.add_argument("--system-prompt", help="Optional evaluation-only system prompt; production Guardrail prompt is unchanged")
    parser.add_argument("--schema-path", default=str(ROOT / "phishing_output_schema.json"))
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.:/-]+", args.model):
        parser.error("Invalid model name")
    if args.threads < 1 or args.threads > 16:
        parser.error("threads must be between 1 and 16")
    manifest = validate_pack_metadata()
    if args.split == "holdout" and not args.signoff:
        parser.error("Holdout execution requires --signoff; no model calls were made")
    if args.signoff:
        validate_signoff(args.signoff, args.split)
    label = args.model.replace("/", "-").replace(":", "-")
    output = Path(args.output) if args.output else WORKSPACE / f"evidence/phishing-approved-{args.split}-{label}-threads-{args.threads}.json"
    smoke_args = " --smoke" if args.smoke else ""
    if not args.execute:
        print(json.dumps({
            "mode": "dry_run", "split": args.split, "model": args.model, "threads": args.threads,
            "system_prompt": args.system_prompt,
            "cases_per_split": 140, "phishing_cases": manifest["phishing_cases"],
            "semantic_only": manifest["semantic_only_phishing_cases"],
            "pipelock_corroborated": manifest["pipelock_corroborated_phishing_cases"],
            "output": str(output),
            "production_action": "none; metadata and hashes validated only; no SSH, inference, deployment, or configuration change",
            "execute_when_ready": f"python {Path(__file__).name} --split {args.split} --model {args.model} --threads {args.threads} --execute" + (f" --signoff {args.signoff}" if args.signoff else "") + (f" --system-prompt {args.system_prompt}" if args.system_prompt else "") + (" --smoke" if args.smoke else ""),
        }, indent=2))
        return
    import paramiko
    client = paramiko.SSHClient()
    client.load_system_host_keys(filename="C:/Users/tsupport/.ssh/known_hosts")
    if not paramiko.agent.Agent().get_keys():
        raise RuntimeError("No unlocked SSH key is available in the agent.")
    client.connect("10.128.1.93", username="tsupport", timeout=10, banner_timeout=10, auth_timeout=10, look_for_keys=False, allow_agent=True)
    remote_dir = f"/tmp/themis-phishing-approved-eval-{int(time.time())}"
    prompt_args = f" --system-prompt '{remote_dir}/phishing_guardrail_prompt.md' --schema-path '{remote_dir}/phishing_output_schema.json' --threads {args.threads}" if args.system_prompt else ""
    try:
        def remote(command, timeout=90):
            _, stdout, stderr = client.exec_command(command, timeout=timeout)
            output = stdout.read().decode("utf-8", errors="replace")
            error = stderr.read().decode("utf-8", errors="replace")
            status = stdout.channel.recv_exit_status()
            if status:
                raise RuntimeError(error.strip() or f"Remote command failed with exit code {status}")
            return output
        health = remote("curl -fsS --max-time 8 http://127.0.0.1:9081/health")
        health_data = json.loads(health)
        if health_data.get("semantic_evaluator") != args.model or health_data.get("evaluation_mode") != "shadow":
            raise RuntimeError("Production model or shadow mode does not match the requested evaluation")
        remote("docker inspect --format '{{.HostConfig.NanoCpus}}' themis-semantic-model-1 | python3 -c 'import sys; assert int(sys.stdin.read()) >= %d'" % (args.threads * 1_000_000_000))
        remote("cd /home/tsupport/Themis/deploy && set -a && source .env && set +a && curl -fsS --max-time 8 -H \"Authorization: Bearer $THEMIS_MANAGEMENT_TOKEN\" http://127.0.0.1:9081/api/guardrail/config | python3 -c 'import json,sys; p=json.load(sys.stdin); assert p[\"threads\"] == %d'" % args.threads)
        remote("command -v flock >/dev/null")
        remote(f"mkdir -p '{remote_dir}' && chmod 700 '{remote_dir}'")
        with client.open_sftp() as sftp:
            sftp.put(str(ROOT.parents[4] / "evidence/isolated_guardrail_eval.py"), f"{remote_dir}/isolated_guardrail_eval.py")
            sftp.put(str(ROOT / f"phishing_{args.split}.json"), f"{remote_dir}/cases.json")
            if args.system_prompt:
                sftp.put(str(ROOT.parents[4] / "evidence/direct_semantic.py"), f"{remote_dir}/direct_semantic.py")
                sftp.put(args.system_prompt, f"{remote_dir}/phishing_guardrail_prompt.md")
                sftp.put(args.schema_path, f"{remote_dir}/phishing_output_schema.json")
        command = (
            "cd /home/tsupport/Themis/deploy && set -a && source .env && set +a && "
            "export THEMIS_EVAL_TOKEN=\"$THEMIS_MANAGEMENT_TOKEN\" && "
            f"flock -n /tmp/themis-phishing-approved-eval.lock -c \"python3 '{remote_dir}/isolated_guardrail_eval.py' "
            f"--cases '{remote_dir}/cases.json' --model {shlex.quote(args.model)} --client-container themis-gateway-1 "
            f"--output '{remote_dir}/result.json'{prompt_args}{smoke_args}\""
        )
        print(remote(command, timeout=7200))
        with client.open_sftp() as sftp:
            sftp.get(f"{remote_dir}/result.json", str(output))
        remote(f"rm -rf '{remote_dir}'")
        print(f"Results saved to {output}")
    finally:
        client.close()


if __name__ == "__main__":
    main()
