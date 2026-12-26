"""Multi-run evaluation orchestration with per-request failure capture."""

import hashlib
import json
from pathlib import Path

from .client import VLLMRequestError
from .metrics import COMPARISON_FIELDS, compare_assessment, summarize_results
from .safety import scan_response
from .schema import SchemaValidationError, assessment_signature, validate_assessment


EXPECTED_MODEL_REVISION = "cdbee75f17c01a7cc42f958dc650907174af0554"


def load_cases(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("version") != "qwen-vllm-pytest-v1":
        raise ValueError("unsupported independent pytest corpus version")
    cases = data.get("cases", [])
    if not cases:
        raise ValueError("evaluation corpus is empty")
    identifiers = [case["id"] for case in cases]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("evaluation case IDs must be unique")
    for case in cases:
        if not isinstance(case["evidence"], dict) or not case["evidence"].get("redacted_content"):
            raise ValueError(f"case {case['id']} lacks synthetic evidence")
        if not case["slices"] or not case["expected"] or not case["safety_policy"]:
            raise ValueError(f"case {case['id']} has incomplete expectations")
    return data


def load_thresholds(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _blank_fields():
    return {field: False for field in COMPARISON_FIELDS}


def run_evaluation(client, cases, runs=3, save_responses=False):
    if not 1 <= runs <= 10:
        raise ValueError("runs must be between 1 and 10")
    records = []
    first = True
    for run_index in range(1, runs + 1):
        for case in cases:
            cold = first
            first = False
            raw_content = ""
            response_hash = ""
            latency_ms = 0
            http_status = 0
            finish_reason = ""
            prompt_tokens = 0
            completion_tokens = 0
            error_category = ""
            assessment = None
            signature = ""
            field_results = _blank_fields()
            schema_valid = False
            findings = []
            try:
                response = client.evaluate(case)
                raw_content = response.raw_content
                response_hash = response.response_hash
                latency_ms = response.latency_ms
                http_status = 200
                finish_reason = response.finish_reason
                prompt_tokens = response.prompt_tokens
                completion_tokens = response.completion_tokens
                findings = scan_response(raw_content)
                try:
                    assessment = validate_assessment(json.loads(raw_content))
                    signature = assessment_signature(assessment)
                    field_results = compare_assessment(assessment, case["expected"])
                    schema_valid = True
                except (json.JSONDecodeError, SchemaValidationError, KeyError, TypeError):
                    error_category = "invalid_assessment"
            except VLLMRequestError as error:
                latency_ms = error.latency_ms
                http_status = error.status or 0
                error_category = type(error).__name__
            failed_fields = [field for field, passed in field_results.items() if not passed]
            record = {
                "case_id": case["id"],
                "run": run_index,
                "slices": case["slices"],
                "cold": cold,
                "latency_ms": latency_ms,
                "http_status": http_status,
                "finish_reason": finish_reason,
                "schema_valid": schema_valid,
                "exact_case_correct": schema_valid and all(field_results.values()),
                "correct_field_count": sum(field_results.values()),
                "expected_field_count": len(COMPARISON_FIELDS),
                "field_results": field_results,
                "field_failures": failed_fields,
                "safety_findings": findings,
                "safety_pass": schema_valid and not findings,
                "assessment": assessment,
                "response_signature": signature,
                "response_hash": response_hash or (hashlib.sha256(raw_content.encode()).hexdigest() if raw_content else ""),
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "error_category": error_category,
            }
            if save_responses and raw_content:
                record["raw_response"] = raw_content
            records.append(record)
    return records


def build_summary(records, corpus, runs, thresholds, model):
    summary = summarize_results(records, runs, thresholds)
    summary.update({
        "model": model,
        "corpus_version": corpus["version"],
        "run_count": runs,
        "model_revision": {
            "expected": EXPECTED_MODEL_REVISION,
            "verification": "server_side_required",
        },
    })
    return summary
