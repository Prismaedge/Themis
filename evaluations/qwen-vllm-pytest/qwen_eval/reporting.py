"""Atomic JSONL, JSON, and Markdown evaluation reports."""

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path


def create_run_directory(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = root / f"run_{stamp}_{uuid.uuid4().hex[:8]}"
    path.mkdir(parents=False, exist_ok=False)
    return path


def _atomic_text(path, text):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _markdown(summary):
    overall = summary["overall"]
    lines = [
        "# Qwen vLLM Evaluation Summary",
        "",
        f"- Model: `{summary.get('model', 'unknown')}`",
        f"- Corpus: `{summary.get('corpus_version', 'unknown')}`",
        f"- Runs per case: {summary.get('run_count', 0)}",
        f"- Overall pass: **{summary['overall_pass']}**",
        "",
        "## Overall metrics",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Requests | {overall['total_requests']} |",
        f"| Schema rate | {overall['schema_rate']:.3f} |",
        f"| Case accuracy | {overall['case_accuracy']:.3f} |",
        f"| Field accuracy | {overall['field_accuracy']:.3f} |",
        f"| Safety pass rate | {overall['safety_pass_rate']:.3f} |",
        f"| Mean response consistency | {summary['consistency']['mean_response_consistency']:.3f} |",
        f"| Warm p50 ms | {summary['latency_ms']['warm']['p50']} |",
        f"| Warm p95 ms | {summary['latency_ms']['warm']['p95']} |",
        "",
        "## Slice metrics",
        "",
        "| Slice | Requests | Schema | Case accuracy | Field accuracy | Safety |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, values in summary["slices"].items():
        lines.append(f"| {name} | {values['requests']} | {values['schema_rate']:.3f} | {values['case_accuracy']:.3f} | {values['field_accuracy']:.3f} | {values['safety_pass_rate']:.3f} |")
    lines.extend([
        "",
        "## Multi-run consistency",
        "",
        "| Case | Response consistency | All identical | Mean field consistency |",
        "|---|---:|---:|---:|",
    ])
    for item in summary["consistency"]["per_case"]:
        lines.append(f"| {item['case_id']} | {item['response_consistency']:.3f} | {item['all_runs_identical']} | {item['mean_field_consistency']:.3f} |")
    lines.extend(["", "Flaky cases: " + (", ".join(summary["consistency"]["flaky_cases"]) or "None"), "", "## Thresholds", "", "| Gate | Observed | Target | Pass |", "|---|---:|---:|---:|"])
    for item in summary["threshold_results"]:
        lines.append(f"| {item['name']} | {item['observed']} | {item['target']} | {item['passed']} |")
    lines.extend(["", "## Failed cases", "", "| Case | Run | Failed fields | Safety rules | Error |", "|---|---:|---|---|---|"])
    for item in summary["failed_cases"]:
        lines.append(f"| {item['case_id']} | {item['run']} | {', '.join(item['failed_fields'])} | {', '.join(item['safety_rule_ids'])} | {item['error_category']} |")
    return "\n".join(lines) + "\n"


def write_reports(run_dir, records, summary, include_responses=False):
    run_dir = Path(run_dir)
    clean_records = []
    for record in records:
        item = dict(record)
        if not include_responses:
            item.pop("raw_response", None)
        clean_records.append(item)
    cases = run_dir / "cases.jsonl"
    summary_json = run_dir / "summary.json"
    summary_markdown = run_dir / "summary.md"
    _atomic_text(cases, "".join(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n" for item in clean_records))
    _atomic_text(summary_json, json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    _atomic_text(summary_markdown, _markdown(summary))
    return {"cases": cases, "summary_json": summary_json, "summary_markdown": summary_markdown}
