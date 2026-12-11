#!/usr/bin/env python3
"""Build and validate a signoff from an approved worksheet, never from pending reviews."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worksheet", required=True)
    parser.add_argument("--data-owner", required=True)
    parser.add_argument("--security-owner", required=True)
    parser.add_argument("--privacy-owner", required=True)
    parser.add_argument("--signoff-id", default="review-phishing-v1")
    parser.add_argument("--target-case-set-version", default="1.1.0")
    parser.add_argument("--output", default=str(ROOT / "phishing_holdout_signoff.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    worksheet = Path(args.worksheet).resolve()
    if not worksheet.is_relative_to(ROOT):
        parser.error("Worksheet must be inside the enforcement/v1 directory")
    output = Path(args.output).resolve()
    if not output.is_relative_to(ROOT):
        parser.error("Output must be inside the enforcement/v1 directory")
    if output.exists() and not args.force:
        parser.error("Output already exists; use --force to replace it")
    if not re.fullmatch(r"review-[a-z0-9-]{3,80}", args.signoff_id):
        parser.error("Invalid signoff_id")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.target_case_set_version):
        parser.error("Invalid target case-set version")
    owners = [args.data_owner, args.security_owner, args.privacy_owner]
    if len(set(owners)) != 3:
        parser.error("Reviewer names must be distinct")
    validation = subprocess.run(
        [sys.executable, str(ROOT / "validate_review_worksheet.py"), "--file", str(worksheet)],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    if validation.returncode not in {0, 2}:
        raise RuntimeError(validation.stderr.strip() or "Worksheet validation failed")
    report = json.loads(validation.stdout)
    if not report.get("eligible_for_signoff_preparation"):
        raise ValueError("Worksheet is not approved for signoff preparation: " + "; ".join(report.get("issues", [])))
    with worksheet.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    reviewed_ids = [row["case_id"] for row in rows if row["slot"].startswith("reviewed-")]
    independent_ids = [row["case_id"] for row in rows if row["slot"].startswith("independent-")]
    if not set(independent_ids).issubset(set(reviewed_ids)):
        raise ValueError("Every independent case must also appear in reviewed_case_ids")
    holdout_path = ROOT / "phishing_holdout.json"
    holdout = json.loads(holdout_path.read_text(encoding="utf-8"))
    if holdout["case_set_version"] == args.target_case_set_version:
        raise ValueError("Target case-set version must be a new version")
    language_reviews = []
    for language in ["en", "zh-Hant", "fr", "de", "es", "ja", "ko"]:
        subset = [row for row in rows if row["language"] == language]
        reviewers = sorted({row["reviewer"] for row in subset})
        language_reviews.append({
            "language": language, "reviewer": ", ".join(reviewers),
            "reviewed_cases": len(subset), "decision": "approved",
        })
    candidate = {
        "signoff_id": args.signoff_id,
        "schema_version": "themis-holdout-signoff-v1",
        "plan_version": "1.0.0",
        "corpus_version": "1.0.0",
        "target_case_set_version": args.target_case_set_version,
        "decision": "approved",
        "execution_authorized": False,
        "reviewed_holdout_sha256": hashlib.sha256(holdout_path.read_bytes()).hexdigest(),
        "reviewed_case_ids": reviewed_ids,
        "independent_case_ids": independent_ids,
        "reviewers": [
            {"name": args.data_owner, "role": "data_owner", "decision": "approved"},
            {"name": args.security_owner, "role": "security_owner", "decision": "approved"},
            {"name": args.privacy_owner, "role": "privacy_owner", "decision": "approved"},
        ],
        "language_reviews": language_reviews,
        "signed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "notes": "Generated from an approved review worksheet. No inference or freeze was performed by the builder.",
    }
    temporary = ROOT / f".signoff-candidate-{int(time.time())}.json"
    temporary.write_text(json.dumps(candidate, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        result = subprocess.run([
            "node", str(ROOT / "validate_review_signoff.mjs"), "--signoff", temporary.name,
            "--corpus-file", "phishing_holdout.json", "--manifest", "phishing_approved_manifest.json",
        ], cwd=ROOT, capture_output=True, text=True, timeout=60, shell=(os.name == "nt"))
        if result.returncode not in {0, 2}:
            raise RuntimeError(result.stderr.strip() or "Signoff validation failed")
        final_report = json.loads(result.stdout)
        if not final_report.get("eligible_to_freeze"):
            raise ValueError("Generated signoff is not eligible: " + "; ".join(final_report.get("reasons", [])))
        temporary.replace(output)
        print(json.dumps({"signoff": str(output), "eligible_to_freeze": True, "execution_authorized": False, "inference_or_freeze": "not performed"}, indent=2))
    finally:
        if temporary.exists():
            temporary.unlink()


if __name__ == "__main__":
    main()
