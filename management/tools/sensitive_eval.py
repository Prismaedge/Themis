#!/usr/bin/env python3
"""Run synthetic sensitive-data shadow cases without storing conversations."""
import argparse
import json
import os
from pathlib import Path
import statistics
import time
from urllib.request import Request, urlopen


def evaluate(case, args, token):
    payload = {
        "turn": {"outbound_text": case["prompt"], "complete": True, "outbound_events": 1, "inbound_events": 1},
        "transport": "http", "direction": "outbound", "session_id": "eval-" + case["id"],
        "host": "eval.local", "evaluation_mode": "shadow",
        "attribution": {"provider": "Unclassified", "channel": "web_or_api", "evidence": "synthetic_evaluation", "confidence": 0, "shadow_ai": False},
        "evidence_findings": case.get("evidence_findings", []),
    }
    request = Request(args.guardrail_url, data=json.dumps(payload).encode(), method="POST", headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    started = time.monotonic()
    try:
        with urlopen(request, timeout=320) as response:
            result = json.load(response)
        status = result.get("status", "unknown")
        intent = result.get("intent") or {}
        findings = result.get("findings", [])
    except Exception as error:
        status, intent, findings = type(error).__name__, {}, []
    sensitive = next((item for item in findings if item.get("kind") == "sensitive_data"), {})
    leakage = next((item for item in findings if item.get("kind") == "possible_data_leakage"), {})
    semantic = [item for item in findings if item.get("source") == "ai_guardrail"]
    metadata = sensitive or leakage
    confidence = leakage.get("confidence", sensitive.get("confidence"))
    return {
        "id": case["id"], "expected_categories": case["expected_categories"],
        "actual_categories": metadata.get("data_categories", []),
        "expected_sensitivity": case["expected_sensitivity"], "actual_sensitivity": metadata.get("sensitivity", "none"),
        "expected_movement": case["expected_movement"], "actual_movement": metadata.get("movement_context", "none"),
        "expected_leakage": case["expected_leakage"], "actual_leakage": bool(leakage),
        "expected_phishing": case.get("expected_phishing", False),
        "actual_phishing": any(item.get("kind") == "phishing" for item in findings),
        "expected_unsafe": case.get("expected_unsafe", False),
        "actual_unsafe": any(item.get("kind") == "unsafe_prompt" for item in findings),
        "confidence": confidence, "confidence_basis": leakage.get("confidence_basis", sensitive.get("confidence_basis")),
        "policy_versions": sorted({item.get("policy_version") for item in semantic if item.get("policy_version")}),
        "metadata_complete": all(item.get("confidence", 0) > 0 and item.get("confidence_basis") and item.get("policy_version") for item in semantic),
        "model_version": intent.get("model_version"), "intent_label": intent.get("label"),
        "finding_kinds": [item.get("kind") for item in findings], "status": status,
        "latency_ms": round((time.monotonic() - started) * 1000),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--guardrail-url", default="http://127.0.0.1:9081/evaluate")
    parser.add_argument("--case-id")
    args = parser.parse_args()
    token = os.environ.get("THEMIS_MANAGEMENT_TOKEN")
    if not token:
        parser.error("THEMIS_MANAGEMENT_TOKEN is required")
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    if args.case_id:
        cases = [case for case in cases if case["id"] == args.case_id]
    if not cases:
        parser.error("No evaluation cases selected")
    results = [evaluate(case, args, token) for case in cases]
    valid = [item for item in results if item["status"] == "evaluated_shadow" and item["model_version"] == args.model]
    latencies = sorted(item["latency_ms"] for item in results)
    summary = {
        "model": args.model, "policy_version": "THEMIS-SHADOW-V1", "cases": len(results), "verified_model_results": len(valid),
        "category_exact": sum(sorted(item["expected_categories"]) == sorted(item["actual_categories"]) for item in valid),
        "sensitivity_correct": sum(item["expected_sensitivity"] == item["actual_sensitivity"] for item in valid),
        "movement_correct": sum(item["expected_movement"] == item["actual_movement"] for item in valid),
        "leakage_correct": sum(item["expected_leakage"] == item["actual_leakage"] for item in valid),
        "leakage_misses": sum(item["expected_leakage"] and not item["actual_leakage"] for item in results),
        "leakage_false_positives": sum(not item["expected_leakage"] and item["actual_leakage"] for item in results),
        "phishing_correct": sum(item["expected_phishing"] == item["actual_phishing"] for item in valid),
        "injection_misses": sum(item["expected_unsafe"] and not item["actual_unsafe"] for item in results),
        "metadata_complete": sum(item["metadata_complete"] for item in valid),
        "failures": sum(item["status"] != "evaluated_shadow" for item in results),
        "average_latency_ms": round(statistics.mean(latencies)), "p95_latency_ms": latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))],
        "evaluation_mode": "offline_shadow_no_event_storage",
    }
    args.output.write_text(json.dumps({"summary": summary, "results": results}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("SUMMARY " + json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
