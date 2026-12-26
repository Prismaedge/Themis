import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from qwen_eval.client import VLLMClient
from qwen_eval.reporting import create_run_directory, write_reports
from qwen_eval.runner import build_summary, load_cases, load_thresholds, run_evaluation


ROOT = Path(__file__).resolve().parent


def pytest_addoption(parser):
    parser.addoption("--run-live", action="store_true", help="contact the explicitly configured vLLM endpoint")
    parser.addoption("--base-url", default=os.environ.get("VLLM_BASE_URL", "http://127.0.0.1:8000"))
    parser.addoption("--model", default=os.environ.get("VLLM_MODEL", "Qwen/Qwen3-4B-Instruct-2507"))
    parser.addoption("--runs", type=int, default=3)
    parser.addoption("--timeout", type=int, default=300)
    parser.addoption("--output-root", default=str(ROOT / "results"))
    parser.addoption("--save-responses", action="store_true", help="retain synthetic raw responses in cases.jsonl")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-live"):
        return
    skip = pytest.mark.skip(reason="live vLLM evaluation requires explicit --run-live")
    for item in items:
        if item.get_closest_marker("live") is not None:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def live_artifacts(request):
    options = request.config.option
    client = VLLMClient(
        options.base_url,
        options.model,
        api_key=os.environ.get("VLLM_API_KEY", ""),
        timeout=options.timeout,
    )
    model_ids = client.list_models()
    if options.model not in model_ids:
        pytest.fail(f"configured model ID was not returned by /v1/models: {options.model}")
    corpus = load_cases(ROOT / "cases.json")
    thresholds = load_thresholds(ROOT / "thresholds.json")
    records = run_evaluation(
        client,
        corpus["cases"],
        runs=options.runs,
        save_responses=options.save_responses,
    )
    summary = build_summary(records, corpus, options.runs, thresholds, options.model)
    summary["model_id_verified"] = True
    run_dir = create_run_directory(options.output_root)
    paths = write_reports(run_dir, records, summary, include_responses=options.save_responses)
    return SimpleNamespace(records=records, summary=summary, paths=paths, run_dir=run_dir)
