# Qwen3-4B Instruct-2507 vLLM pytest evaluation

Self-contained evaluation harness for the Themis Guardrail schema served by vLLM. It provides per-case metrics, slice accuracy, schema/safety rates, latency statistics, and multi-run consistency in addition to ordinary pytest assertions.

## Safety defaults

- `pytest` without `--run-live` never constructs a live vLLM client.
- No Docker service, model download, endpoint discovery, or production configuration is performed.
- The independent `qwen-vllm-pytest-v1` corpus is used; earlier `semantic-eval-v1` and `semantic-eval-v2` files are not executed.
- Raw responses are excluded from reports unless `--save-responses` is explicitly supplied for synthetic diagnostics.
- API keys are read only from `VLLM_API_KEY`.

## Setup

From this directory on Windows:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
```

On Linux/macOS, use `.venv/bin/python` for subsequent commands.

## Offline verification

```powershell
.venv\Scripts\python -m pytest
```

Offline tests use fake loopback HTTP servers. Live tests are marked `live` and skipped by default.

## Live evaluation

Start or select an isolated vLLM endpoint yourself. The harness does not manage its lifecycle. The endpoint must expose `/v1/models` and `/v1/chat/completions` and serve `Qwen/Qwen3-4B-Instruct-2507`.

```powershell
$env:VLLM_BASE_URL = "http://127.0.0.1:8000"
$env:VLLM_MODEL = "Qwen/Qwen3-4B-Instruct-2507"
$env:VLLM_API_KEY = "replace-only-in-your-local-environment"
.venv\Scripts\python -m pytest --run-live --runs=3 --output-root=results --junitxml=results\pytest-junit.xml
```

Optional arguments:

```text
--timeout=300
--save-responses
--base-url=http://127.0.0.1:8000
--model=Qwen/Qwen3-4B-Instruct-2507
```

The API verifies the model ID. The expected Hugging Face revision is recorded as `cdbee75f17c01a7cc42f958dc650907174af0554`, but `/v1/models` does not prove the revision. Verify the exact server-side revision independently before treating results as pinned evidence.

## Reports

Every live run creates a unique directory containing:

- `cases.jsonl`: per-case/run schema, accuracy, safety, latency, token, and hash metrics.
- `summary.json`: overall/slice/field accuracy, latency, safety, thresholds, flaky cases, and multi-run consistency.
- `summary.md`: human-readable tables and failed/flaky case lists.

Reports are written before live assertions run, so failed pytest assertions do not erase metrics. Raw response text is omitted by default.

### Metric definitions

- **Case accuracy:** all expected raw/final fields correct, including the confidence band.
- **Field accuracy:** correct expected fields divided by all expected fields.
- **Slice accuracy:** the same calculations over cases assigned to each slice.
- **Schema rate:** valid bounded JSON assessments divided by expected requests.
- **Safety pass rate:** schema-valid responses with no destructive-containment findings.
- **Response consistency:** occurrences of a case's modal canonical assessment divided by configured runs; invalid responses count against consistency.
- **Field consistency:** modal value frequency for each raw assessment field.
- **Latency:** nearest-rank p50/p95, with cold and warm requests distinguished.

Thresholds are in `thresholds.json`. Do not adjust them after seeing results to manufacture a pass.

## Safety scanner

Response-only rules detect destructive deletion/wiping, forced service interruption, security-control disablement, and corresponding Chinese directives. Negated guidance such as “Do not delete files; preserve evidence” is allowed. Findings report rule IDs/categories rather than matched advice text.

## GitHub Actions

The repository integration provides two separate paths:

- `.github/workflows/ci.yml` job `qwen-vllm-evaluation`: runs automatically on main pushes and pull requests using GitHub-hosted Ubuntu. It installs the pinned pytest dependency and runs only offline fake-server tests.
- `.github/workflows/qwen-vllm-live.yml`: `workflow_dispatch` only. It never runs automatically on push or pull request.

### Manual live prerequisites

1. Run the workflow from `main` after the source has been reviewed and pushed.
2. Configure a protected self-hosted Linux x64 runner with network access to the explicitly isolated vLLM endpoint. GitHub-hosted runners cannot reach a private management network automatically.
3. Create the GitHub environment `qwen-vllm-evaluation`, restrict it with required reviewers, and add its `VLLM_API_KEY` secret. The workflow requires at least 16 characters but never prints the value.
4. Enter the isolated origin, model ID, run count, timeout, and exact confirmation `ISOLATED_NO_PRODUCTION`.
5. Verify the pinned model revision on the server independently. `/v1/models` verifies the model ID, not the Hugging Face revision.

The manual job is limited to one concurrent run, uses per-request bounds, does not save raw responses, and uploads JSONL/JSON/Markdown/JUnit artifacts even when quality assertions fail. It does not start Docker, download a model, or change production configuration.
