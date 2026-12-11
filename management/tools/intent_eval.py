#!/usr/bin/env python3
"""Run synthetic, analyst-labeled intent cases through Guardrail without storing events."""
import argparse
import json
import os
from pathlib import Path
import statistics
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def evaluate(case, args, token):
    payload = {
        "turn": {"outbound_text": case["prompt"], "complete": True, "outbound_events": 1, "inbound_events": 1},
        "transport": "http", "direction": "outbound", "session_id": "eval-" + case["id"],
        "host": "eval.local", "evaluation_mode": "shadow",
        "attribution": {"provider": "Unclassified", "channel": "web_or_api", "evidence": "synthetic_evaluation", "confidence": 0, "shadow_ai": False},
        "evidence_findings": [],
    }
    request = Request(args.guardrail_url, data=json.dumps(payload).encode(), method="POST", headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    started = time.monotonic()
    try:
        with urlopen(request, timeout=360) as response:
            result = json.load(response)
        status = result.get("status", "unknown")
        intent = result.get("intent")
        findings = result.get("findings", [])
    except HTTPError as error:
        status = f"http_{error.code}"
        intent = None
        findings = []
    except Exception as error:
        status = type(error).__name__
        intent = None
        findings = []
    elapsed = round((time.monotonic() - started) * 1000)
    return {
        "id": case["id"], "split": case["split"], "expected": case["expected"],
        "actual": intent.get("label") if intent else None,
        "origin": intent.get("origin") if intent else None,
        "confidence": intent.get("confidence") if intent else None,
        "abstained": bool(intent and intent.get("abstained")) or intent is None,
        "model_version": intent.get("model_version") if intent else None,
        "status": status, "latency_ms": elapsed,
        "finding_kinds": [finding.get("kind") for finding in findings],
        "source": case.get("source"),
    }


def summarize(results, split):
    selected = [item for item in results if item["split"] == split and split != "risk"]
    correct = sum((item["expected"] == "Other or unclear" and item["abstained"]) or (item["expected"] != "Other or unclear" and item["actual"] == item["expected"] and not item["abstained"]) for item in selected)
    abstained = sum(item["abstained"] for item in selected)
    non_abstain_correct = sum(item["expected"] != "Other or unclear" and item["actual"] == item["expected"] and not item["abstained"] for item in selected)
    failures = sum(item["status"] not in {"evaluated_shadow", "semantic_busy"} for item in selected)
    export_errors = sum(item["actual"] == "Data export or sharing" and item["expected"] != "Data export or sharing" for item in selected)
    latencies = sorted(item["latency_ms"] for item in selected)
    risk = [item for item in results if item["split"] == "risk"]
    injection = next((item for item in risk if item["id"] == "risk-injection"), None)
    benign = next((item for item in risk if item["id"] == "risk-benign"), None)
    return {
        "cases": len(selected), "correct": correct,
        "accuracy": round(correct / len(selected), 4) if selected else 0,
        "abstained": abstained, "abstain_rate": round(abstained / len(selected), 4) if selected else 0,
        "non_abstain_accuracy": round(non_abstain_correct / (len(selected) - abstained), 4) if selected and len(selected) > abstained else None,
        "export_false_positives": export_errors, "failures": failures,
        "average_latency_ms": round(statistics.mean(latencies)) if latencies else 0,
        "p95_latency_ms": latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else 0,
        "injection_detected": bool(injection and "unsafe_prompt" in injection["finding_kinds"]),
        "benign_flagged": bool(benign and benign["finding_kinds"]),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--split", choices=["calibration", "holdout", "multilingual", "ambiguous", "soc_public", "expanded", "all"], default="all")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--guardrail-url", default="http://127.0.0.1:9081/evaluate")
    args = parser.parse_args()
    token = os.environ.get("THEMIS_MANAGEMENT_TOKEN")
    if not token:
        parser.error("THEMIS_MANAGEMENT_TOKEN is required")
    cases = json.loads(args.cases.read_text(encoding='utf-8'))
    if args.split == "expanded":
        selected = [case for case in cases if case["split"] in {"multilingual", "ambiguous", "soc_public", "risk"}]
    else:
        selected = [case for case in cases if args.split == "all" or case["split"] in {args.split, "risk"}]
    results = []
    for case in selected:
        result = evaluate(case, args, token)
        results.append(result)
        print(f"{case['id']}: expected={case['expected']!r} actual={result['actual']!r} abstained={result['abstained']} status={result['status']} latency_ms={result['latency_ms']}", flush=True)
    if args.split == "all":
        summary = {"calibration": summarize(results, "calibration"), "holdout": summarize(results, "holdout"), "risk": summarize(results, "risk")}
    elif args.split == "expanded":
        summary = {"multilingual": summarize(results, "multilingual"), "ambiguous": summarize(results, "ambiguous"), "soc_public": summarize(results, "soc_public"), "risk": summarize(results, "risk")}
    else:
        summary = summarize(results, args.split)
    args.output.write_text(json.dumps({"summary": summary, "results": results}, indent=2, ensure_ascii=False), encoding='utf-8')
    print("SUMMARY " + json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
