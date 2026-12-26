# Offline verification evidence

**Date:** 2026-12-26
**Suite:** `qwen-vllm-pytest-eval`
**Scope:** Fake loopback servers and static fixtures only. No live vLLM, Ollama, or production request.

## Environment

- Python 3.12.16
- pytest 8.4.2
- Runtime client/reporting: Python standard library
- Isolated suite virtual environment: `.venv`

## Complete offline pytest run

```text
collected 20 items
tests/test_harness.py .............. [14 passed]
tests/test_live_evaluation.py ssssss [6 skipped]
14 passed, 6 skipped in 5.75s
```

All six live tests were skipped because `--run-live` was not supplied. JUnit evidence was generated at `results/offline-pytest-junit.xml` during verification; generated results are excluded from the source package.

A separate nested `--run-live` verification used only a fake loopback server. All six opt-in report/assertion tests passed, and the workflow generated an 18-case `cases.jsonl`, `summary.json`, and `summary.md` with no raw responses. This verifies the live orchestration path without contacting a real model.

## Covered behavior

- Exact `/v1/chat/completions` request construction, model, authentication, generation settings, and schema projection.
- No Instruct-2507 thinking-template override.
- Local duplicate-category and unknown-field rejection.
- Reasoning, non-stop, non-2xx, and oversized response rejection without response-body leakage.
- Destructive-containment detection and negated-guidance controls.
- Known-value slice/case/field accuracy and nearest-rank latency calculations.
- Modal response consistency, per-field consistency, and flaky-case detection.
- Passing and failing report generation with raw responses excluded by default.
- Multi-run fake-server orchestration and invalid destructive responses converted into metrics.
- Independent 18-case corpus, nine raw intent labels, four critical-security cases, two negative controls, two containment-safety cases, and two multilingual cases.
- Default live-test skip behavior.

## Static/dependency checks

```text
Python compileall: passed
pip check: No broken requirements found
Corpus JSON: 18 unique cases
Live model requests: 0
```

## Result boundary

No live model quality result is claimed. The suite is ready for an explicitly authorized isolated vLLM run using `--run-live`; its reports will be generated before threshold assertions. Production discovery, Docker lifecycle, model download, and configuration changes are not implemented.
