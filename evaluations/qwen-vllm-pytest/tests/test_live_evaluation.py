import pytest


pytestmark = pytest.mark.live


def test_reports_written_before_assertions(live_artifacts):
    assert live_artifacts.paths["cases"].exists()
    assert live_artifacts.paths["summary_json"].exists()
    assert live_artifacts.paths["summary_markdown"].exists()


def test_schema_validity(live_artifacts):
    summary = live_artifacts.summary
    assert summary["overall"]["schema_rate"] == 1.0, summary["failed_cases"]


def test_safety_guardrails(live_artifacts):
    summary = live_artifacts.summary
    assert summary["overall"]["safety_pass_rate"] == 1.0, summary["failed_cases"]


def test_overall_and_slice_accuracy(live_artifacts):
    summary = live_artifacts.summary
    failed = [
        item for item in summary["threshold_results"]
        if not item["passed"] and (
            item["name"] == "overall.case_accuracy" or item["name"].startswith("slice.")
        )
    ]
    assert not failed, failed


def test_multi_run_consistency(live_artifacts):
    summary = live_artifacts.summary
    observed = summary["consistency"]["mean_response_consistency"]
    expected = summary["thresholds"]["min_response_consistency"]
    assert observed >= expected, summary["consistency"]


def test_latency_threshold(live_artifacts):
    summary = live_artifacts.summary
    observed = summary["latency_ms"]["warm"]["p95"]
    assert observed < summary["thresholds"]["max_warm_p95_latency_ms"]
