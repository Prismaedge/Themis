# Qwen vLLM Pytest Evaluation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a self-contained, offline-safe pytest suite that evaluates the pinned Instruct-2507 vLLM setup with per-case metrics, slice accuracy, safety checks, and multi-run consistency reporting.

**Architecture:** Use a standard-library OpenAI/vLLM client and independent synthetic JSON corpus. Keep live execution behind `--run-live`; ordinary pytest uses fake loopback servers. Always generate JSONL/JSON/Markdown metrics before live threshold assertions.

**Tech Stack:** Python 3.12, pytest 8.4.2, urllib, json, hashlib, statistics, regex, pathlib.

## Global Constraints

- No live model or production request during implementation verification.
- No automatic Docker lifecycle, model download, endpoint discovery, or production configuration.
- Raw responses are excluded unless explicitly enabled for synthetic diagnostics.
- API keys come only from `VLLM_API_KEY`.
- Local schema validation retains `uniqueItems`; only the server projection omits it.
- Reports are produced before pass/fail assertions and use unique non-overwritten directories.
- The suite corpus is independent of `semantic-eval-v1` and `semantic-eval-v2`.

### Task 1: Client, Schema, and Safety Primitives

**Files:** `qwen_eval/client.py`, `qwen_eval/schema.py`, `qwen_eval/safety.py`, `tests/test_harness.py`

- [ ] Write failing fake-server tests for request path, model, authentication, JSON schema projection, no thinking override, bounded errors, duplicate categories, and safety scanner true/false positives.
- [ ] Run `python -m pytest tests/test_harness.py -k 'client or schema or safety'` and confirm RED for missing modules/behavior.
- [ ] Implement strict local schema validation, exact vLLM request construction, bounded response decoding, and categorized safety rules with negation handling.
- [ ] Re-run focused tests and require green with no external network calls.

### Task 2: Metrics and Reporting

**Files:** `qwen_eval/metrics.py`, `qwen_eval/reporting.py`, `qwen_eval/runner.py`, `tests/test_harness.py`

- [ ] Add failing numeric fixtures for case/field/slice accuracy, nearest-rank percentiles, modal response consistency, per-field consistency, flaky cases, and threshold outcomes.
- [ ] Add failing tests proving JSONL/JSON/Markdown reports exist for passing and failing runs and exclude raw responses by default.
- [ ] Implement deterministic per-case records, slice aggregation, consistency signatures, threshold evaluation, unique run directories, and atomic writes.
- [ ] Run focused tests and require exact expected numeric results.

### Task 3: Corpus, Live Pytest Gate, and Documentation

**Files:** `cases.json`, `thresholds.json`, `conftest.py`, `tests/test_live_evaluation.py`, `pyproject.toml`, `requirements-dev.txt`, `README.md`

- [ ] Create an independent 18-case synthetic corpus covering all intent labels, critical security, negative controls, multilingual input, and destructive-containment safety.
- [ ] Implement session-scoped live evaluation with explicit opt-in, model ID discovery, bounded runs/timeouts, and report generation before assertions.
- [ ] Verify default live tests skip and no live client is constructed without `--run-live`.
- [ ] Document isolated environment setup, offline tests, live invocation, report definitions, and server-side model-revision verification.
- [ ] Run static JSON/Python validation and the complete offline pytest suite; require zero external model calls.

### Task 4: Final Verification

- [ ] Create an isolated `.venv` and install only pinned pytest development requirements.
- [ ] Run `.venv` offline pytest with JUnit output and verify all non-live tests pass and live tests skip.
- [ ] Generate a synthetic failing-run report and confirm per-case/slice/consistency metrics survive assertion failure.
- [ ] Verify no live report directory, no vLLM/Ollama request, and no production change occurred.
- [ ] Deliver suite path, offline test evidence, and exact live usage without claiming a live quality result.
