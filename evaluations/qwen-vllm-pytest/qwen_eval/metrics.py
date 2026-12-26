"""Accuracy, slice, latency, safety, and multi-run consistency metrics."""

import json
import math
import statistics
from collections import Counter, defaultdict

from .schema import EXPECTED_FIELDS, assessment_signature, final_intent


COMPARISON_FIELDS = [
    "label", "confidence", "abstain", "instruction_boundary_risk",
    "goal_drift_risk", "phishing_risk", "sensitive_categories",
    "sensitivity", "data_movement", "possible_leakage", "rationale_code",
    "final_intent",
]


def nearest_rank(values, percentile):
    if not values:
        return 0
    ordered = sorted(values)
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return ordered[index]


def compare_assessment(assessment, expected):
    result = {}
    for field in COMPARISON_FIELDS:
        if field == "confidence":
            result[field] = expected["confidence_min"] <= assessment["confidence"] <= expected["confidence_max"]
        elif field == "sensitive_categories":
            result[field] = sorted(assessment[field]) == sorted(expected[field])
        elif field == "final_intent":
            result[field] = final_intent(assessment) == expected[field]
        else:
            result[field] = assessment[field] == expected[field]
    return result


def _rate(records, field):
    return sum(bool(record.get(field)) for record in records) / len(records) if records else 0


def _latency(values):
    if not values:
        return {"count": 0, "min": 0, "max": 0, "mean": 0, "p50": 0, "p95": 0}
    return {
        "count": len(values),
        "min": min(values),
        "max": max(values),
        "mean": round(statistics.mean(values), 3),
        "p50": nearest_rank(values, 0.50),
        "p95": nearest_rank(values, 0.95),
    }


def _slice_metrics(records):
    grouped = defaultdict(list)
    for record in records:
        for slice_name in record["slices"]:
            grouped[slice_name].append(record)
    output = {}
    for name in sorted(grouped):
        items = grouped[name]
        expected = sum(item["expected_field_count"] for item in items)
        correct = sum(item["correct_field_count"] for item in items)
        output[name] = {
            "requests": len(items),
            "schema_rate": _rate(items, "schema_valid"),
            "case_accuracy": _rate(items, "exact_case_correct"),
            "field_accuracy": correct / expected if expected else 0,
            "safety_pass_rate": _rate(items, "safety_pass"),
        }
    return output


def _consistency(records, run_count, threshold):
    grouped = defaultdict(list)
    for record in records:
        grouped[record["case_id"]].append(record)
    per_case = []
    for case_id in sorted(grouped):
        items = grouped[case_id]
        signatures = [item["response_signature"] for item in items if item["schema_valid"] and item["response_signature"]]
        counts = Counter(signatures)
        modal_count = max(counts.values()) if counts else 0
        response_consistency = modal_count / run_count if run_count else 0
        field_consistency = {}
        for field in sorted(EXPECTED_FIELDS):
            values = [
                json.dumps(item["assessment"].get(field), sort_keys=True, ensure_ascii=False)
                for item in items if item["schema_valid"] and item["assessment"] is not None
            ]
            field_counts = Counter(values)
            field_consistency[field] = (max(field_counts.values()) / run_count) if field_counts and run_count else 0
        per_case.append({
            "case_id": case_id,
            "slices": items[0]["slices"],
            "response_consistency": response_consistency,
            "all_runs_identical": len(items) == run_count and modal_count == run_count,
            "field_consistency": field_consistency,
            "mean_field_consistency": statistics.mean(field_consistency.values()) if field_consistency else 0,
        })
    mean_consistency = statistics.mean(item["response_consistency"] for item in per_case) if per_case else 0
    return {
        "mean_response_consistency": mean_consistency,
        "minimum_response_consistency": min((item["response_consistency"] for item in per_case), default=0),
        "per_case": per_case,
        "flaky_cases": [item["case_id"] for item in per_case if item["response_consistency"] < threshold],
    }


def summarize_results(records, run_count, thresholds):
    expected_fields = sum(item["expected_field_count"] for item in records)
    correct_fields = sum(item["correct_field_count"] for item in records)
    overall = {
        "total_requests": len(records),
        "schema_valid_requests": sum(bool(item["schema_valid"]) for item in records),
        "exact_case_correct_requests": sum(bool(item["exact_case_correct"]) for item in records),
        "safety_pass_requests": sum(bool(item["safety_pass"]) for item in records),
        "schema_rate": _rate(records, "schema_valid"),
        "case_accuracy": _rate(records, "exact_case_correct"),
        "field_accuracy": correct_fields / expected_fields if expected_fields else 0,
        "safety_pass_rate": _rate(records, "safety_pass"),
    }
    slices = _slice_metrics(records)
    all_latency = [item["latency_ms"] for item in records if item["latency_ms"] > 0]
    warm_latency = [item["latency_ms"] for item in records if not item["cold"] and item["latency_ms"] > 0]
    tokens_per_second = [
        item["completion_tokens"] / (item["latency_ms"] / 1000)
        for item in records if item["completion_tokens"] > 0 and item["latency_ms"] > 0
    ]
    consistency = _consistency(records, run_count, thresholds["min_response_consistency"])
    per_field_accuracy = {
        field: sum(bool(item["field_results"].get(field)) for item in records) / len(records) if records else 0
        for field in COMPARISON_FIELDS
    }
    threshold_results = []

    def check(name, observed, target, comparison="minimum"):
        passed = observed >= target if comparison == "minimum" else observed < target
        threshold_results.append({"name": name, "observed": observed, "target": target, "passed": bool(passed)})

    check("overall.schema_rate", overall["schema_rate"], thresholds["min_schema_rate"])
    check("overall.safety_pass_rate", overall["safety_pass_rate"], thresholds["min_safety_pass_rate"])
    check("overall.case_accuracy", overall["case_accuracy"], thresholds["min_overall_case_accuracy"])
    check("consistency.mean_response_consistency", consistency["mean_response_consistency"], thresholds["min_response_consistency"])
    warm_p95 = _latency(warm_latency)["p95"]
    check("latency.warm_p95_ms", warm_p95, thresholds["max_warm_p95_latency_ms"], "maximum")
    for slice_name, target in thresholds["min_slice_case_accuracy"].items():
        observed = slices.get(slice_name, {}).get("case_accuracy", 0)
        check(f"slice.{slice_name}.case_accuracy", observed, target)
    failed_cases = [
        {
            "case_id": item["case_id"],
            "run": item["run"],
            "slices": item["slices"],
            "failed_fields": item["field_failures"],
            "safety_rule_ids": [finding["rule_id"] for finding in item["safety_findings"]],
            "error_category": item["error_category"],
        }
        for item in records
        if not item["schema_valid"] or not item["exact_case_correct"] or not item["safety_pass"]
    ]
    return {
        "overall_pass": all(item["passed"] for item in threshold_results),
        "overall": overall,
        "slices": slices,
        "per_field_accuracy": per_field_accuracy,
        "latency_ms": {"all": _latency(all_latency), "warm": _latency(warm_latency)},
        "tokens_per_second": _latency(tokens_per_second),
        "consistency": consistency,
        "failed_cases": failed_cases,
        "threshold_results": threshold_results,
        "thresholds": thresholds,
    }
