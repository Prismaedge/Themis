# Repository-Wide Assurance Wave 0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a complete classified reference inventory, reconcile the existing bug ledger, separate achieved assurance from targets, execute existing E1/E2 evidence, and publish CI coverage without overstating proof.

**Architecture:** Add strict reference/evidence contracts and offline-tested standard-library tooling. Generate a reviewable inventory from Git and merged PR metadata, require explicit human classification, execute checked-in Go properties through JSON test events, and generate non-sensitive coverage reports. Existing E3 targets remain targets unless pinned, hash-valid proof artifacts are present.

**Tech Stack:** Python standard library, Go 1.26 `go test -json`, Node.js 26, AJV, Git, GitHub REST pull metadata, GitHub Actions.

## Global Constraints

- Implement on a reviewed branch descended from `docs/repository-wide-assurance`; keep PR #35 independent.
- Do not change production services, routes, Compose files, installers, SIC, model settings, deployed configuration, or AI gates.
- Do not run live models or relax existing evaluation gates.
- Keep prior corpora, evaluation reports, models, and mutation manifests immutable.
- E1 is sampled property evidence, E2 is exhaustive only over its published finite domain, and E3 proves only its stated model under stated assumptions.
- `assurance_achieved` must never exceed `assurance_target`; E0 historical examples cannot make a bug `verified`.
- No blank deferral, unclassified reference, external counterexample dependency, or unavailable E3 proof artifact may pass silently.
- Credentials are optional environment inputs only; never print or persist them. Tests use offline fixtures and no network.
- Commit each task only after its checks pass and the owner approves that commit checkpoint.

## File map

| Path | Responsibility |
| --- | --- |
| `verification/reference-inventory.schema.json` | Closed reference-classification contract |
| `verification/merged-prs.json` | Sanitized merged-PR metadata snapshot |
| `verification/reference-inventory.json` | Complete classified commit/PR/test-reference snapshot |
| `verification/fetch_pr_history.py` | Bounded public GitHub merged-PR ingestion |
| `verification/inventory_references.py` | Deterministic Git/PR/test-reference consolidation |
| `verification/validate_references.py` | Classification, deduplication, and ledger-reference validation |
| `verification/run_evidence.py` | Bounded Go JSON test execution and passed-test identity validation |
| `verification/promote_evidence.py` | Conservative achieved-assurance promotion from executed evidence |
| `verification/coverage_report.py` | Non-sensitive subsystem/status/assurance summary |
| `verification/bug-ledger.json` | Curated originating defects and duplicates |
| `verification/invariant-registry.json` | Target/achieved assurance plus execution contracts |
| `.github/workflows/verification.yml` | Static validation and CI evidence artifacts |

---

### Task 1: Target Versus Achieved Assurance Contract

**Files:**
- Modify: `verification/invariant-registry.schema.json`
- Modify: `verification/validate_ledger.py`
- Modify: `verification/test_validate_ledger.py`
- Modify: `verification/invariant-registry.json`

**Interfaces:**
- Adds `assurance_achieved: E0|E1|E2|E3|E4`.
- Adds `execution_evidence: [{command, artifact, sha256, budget, environment}]`.
- Produces strict validation for target/achieved ordering, E2 domains, E3 internal artifacts, and verified-bug evidence.

- [ ] **Step 1: Extend validator fixtures and write failing tests**

In `valid_documents()`, add to the invariant:

```python
"assurance_achieved": "E1",
"execution_evidence": [{
    "command": "go test -count=1 -json ./themis",
    "artifact": "",
    "sha256": "",
    "budget": "checked-in deterministic generated properties",
    "environment": "go-test-json-v1",
}],
```

Add these tests:

```python
def test_achieved_assurance_cannot_exceed_target(self):
    bugs, registry = valid_documents()
    registry["invariants"][0]["assurance_target"] = "E1"
    registry["invariants"][0]["assurance_achieved"] = "E2"
    self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)

def test_nonzero_achieved_assurance_requires_execution_evidence(self):
    bugs, registry = valid_documents()
    registry["invariants"][0]["execution_evidence"] = []
    self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)

def test_e0_invariant_cannot_verify_bug(self):
    bugs, registry = valid_documents()
    registry["invariants"][0]["assurance_target"] = "E0"
    registry["invariants"][0]["assurance_achieved"] = "E0"
    registry["invariants"][0]["execution_evidence"] = []
    self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)

def test_e3_requires_internal_hash_valid_artifact(self):
    bugs, registry = valid_documents()
    item = registry["invariants"][0]
    item["assurance_target"] = item["assurance_achieved"] = "E3"
    item["proof_artifacts"] = ["../outside/tlc.txt"]
    item["execution_evidence"][0].update({"artifact": "../outside/tlc.txt", "sha256": "a" * 64})
    self.assertNotEqual(self.run_validator(bugs, registry).returncode, 0)
```

- [ ] **Step 2: Verify RED**

```bash
python -m unittest -v verification/test_validate_ledger.py
```

Expected: failures because achieved assurance and execution evidence are unsupported.

- [ ] **Step 3: Implement strict evidence validation**

Add `import hashlib` to `validate_ledger.py`, then add:

```python
ASSURANCE_RANK = {name: index for index, name in enumerate(("E0", "E1", "E2", "E3", "E4"))}
EVIDENCE_FIELDS = {"command", "artifact", "sha256", "budget", "environment"}
INVARIANT_FIELDS.update({"assurance_achieved", "execution_evidence"})


def contained_relative(value: str) -> bool:
    path = Path(value)
    return bool(value) and not path.is_absolute() and ".." not in path.parts and "\\" not in value


def validate_execution(invariant: dict, path: str, errors: Errors) -> None:
    target = invariant.get("assurance_target")
    achieved = invariant.get("assurance_achieved")
    if achieved not in ASSURANCE:
        errors.add(path + ".assurance_achieved", "unsupported achieved assurance")
        return
    if target in ASSURANCE_RANK and ASSURANCE_RANK[achieved] > ASSURANCE_RANK[target]:
        errors.add(path + ".assurance_achieved", "exceeds assurance target")
    evidence = invariant.get("execution_evidence")
    if not isinstance(evidence, list):
        errors.add(path + ".execution_evidence", "must be an array")
        return
    if achieved != "E0" and not evidence:
        errors.add(path + ".execution_evidence", "nonzero achieved assurance requires evidence")
    for index, item in enumerate(evidence):
        item_path = f"{path}.execution_evidence[{index}]"
        if not isinstance(item, dict):
            errors.add(item_path, "must be an object")
            continue
        exact_fields(item, EVIDENCE_FIELDS, item_path, errors)
        for field in ("command", "budget", "environment"):
            if not isinstance(item.get(field), str) or not item[field].strip():
                errors.add(item_path + "." + field, "must be nonempty")
        artifact, digest = item.get("artifact"), item.get("sha256")
        if not isinstance(artifact, str) or not isinstance(digest, str):
            errors.add(item_path, "artifact and sha256 must be strings")
        elif artifact:
            if not contained_relative(artifact) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                errors.add(item_path, "artifact must be contained and have a SHA-256 digest")
            elif not (Path(__file__).resolve().parent.parent / artifact).is_file():
                errors.add(item_path + ".artifact", "artifact is unavailable")
            elif hashlib.sha256((Path(__file__).resolve().parent.parent / artifact).read_bytes()).hexdigest() != digest:
                errors.add(item_path + ".artifact", "artifact SHA-256 mismatch")
    if achieved == "E3":
        proofs = invariant.get("proof_artifacts")
        if not proofs or any(not contained_relative(item) for item in proofs):
            errors.add(path + ".proof_artifacts", "E3 requires contained proof artifacts")
        else:
            for proof in proofs:
                if not any(isinstance(item, dict) and item.get("artifact") == proof and item.get("sha256") for item in evidence):
                    errors.add(path + ".execution_evidence", f"missing hash-addressed evidence for {proof}")
```

Change `validate_invariants()` to return `dict[str, dict]` keyed by invariant ID, call `validate_execution()` for every invariant, and require a finite domain when either target or achieved assurance is E2. In `validate_bugs()`, use the full records: a verified bug requires approved invariants and `ASSURANCE_RANK.get(record.get("assurance_achieved"), -1) >= 1` for every linked invariant. Unknown IDs still produce validation errors rather than exceptions.

- [ ] **Step 4: Update JSON Schemas and initialize achieved levels conservatively**

Add the two required fields and closed execution-evidence item schema to `invariant-registry.schema.json`. Add conditional E2 domain checks for `assurance_achieved` as well as `assurance_target`.

Migrate every current registry item with:

```json
"assurance_achieved": "E0",
"execution_evidence": []
```

This temporarily makes verified-bug validation fail; no current bug is `verified`, so the checked-in ledger remains valid.

- [ ] **Step 5: Verify GREEN and commit**

```bash
python -m unittest -v verification/test_validate_ledger.py
python verification/validate_ledger.py --bugs verification/bug-ledger.json --registry verification/invariant-registry.json
node verification/test_schemas.mjs
git add verification/invariant-registry.schema.json verification/validate_ledger.py verification/test_validate_ledger.py verification/invariant-registry.json
git commit -m "test: separate achieved assurance from targets"
```

Expected: all commands exit 0 before commit.

### Task 2: Offline-Tested Git and Merged-PR Reference Inventory

**Files:**
- Create: `verification/reference-inventory.schema.json`
- Create: `verification/fetch_pr_history.py`
- Create: `verification/inventory_references.py`
- Create: `verification/validate_references.py`
- Create: `verification/test_inventory_references.py`
- Create: `verification/merged-prs.json`
- Create: `verification/reference-inventory.json`

**Interfaces:**
- `fetch_pr_history.py --output PATH` writes sanitized merged PR metadata and refuses overwrite.
- `consolidate(commits: list[dict], prs: list[dict]) -> list[dict]` builds deterministic references.
- `validate_references(references: list[dict], bugs: list[dict]) -> None` raises `ValueError` on invalid classification.
- `reference(**overrides) -> dict` is the test fixture factory with the closed fields defined below.
- `inventory_references.py --prs PATH --output PATH` consolidates keyword commits, merged PRs, and commits touching regression tests.
- `validate_references.py --references PATH --bugs PATH` rejects unclassified/duplicate/unknown references.

- [ ] **Step 1: Write offline consolidation and validation tests**

Use temporary Git/PR fixtures and test these pure functions:

```python
def test_merges_keyword_pr_and_test_references_without_duplicates(self):
    prs = [{"number": 35, "merge_commit_sha": "b" * 40, "head_sha": "a" * 40, "title": "Fix scope", "merged_at": "2026-12-30T00:00:00Z"}]
    commits = [{"sha": "a" * 40, "parents": [], "subject": "feature with regression coverage", "touches_tests": True}]
    references = consolidate(commits, prs)
    identities = {(item["kind"], tuple(item["commits"])) for item in references}
    self.assertIn(("pull_request", ("b" * 40,)), identities)
    self.assertIn(("regression_test", ("a" * 40,)), identities)
    self.assertTrue(all(item["classification"] == "unreviewed" for item in references))


def test_unreviewed_reference_fails_validation(self):
    with self.assertRaises(ValueError):
        validate_references([reference(classification="unreviewed")], [])


def test_non_defect_requires_reason(self):
    with self.assertRaises(ValueError):
        validate_references([reference(classification="non_defect", reason="")], [])
```

Implement `reference()` as a test fixture factory with the exact fields below; do not mock network access.

- [ ] **Step 2: Verify RED**

```bash
python -m unittest -v verification/test_inventory_references.py
```

Expected: import/function failures because the inventory modules do not exist.

- [ ] **Step 3: Implement the closed reference contract**

Each reference contains exactly:

```json
{
  "reference_id": "pull_request:35",
  "kind": "commit|pull_request|regression_test",
  "commits": ["40-lowercase-hex"],
  "pr_number": 35,
  "subject": "content-safe subject",
  "classification": "unreviewed|originating_fix|duplicate|non_defect",
  "canonical_bug_id": "BUG-0001",
  "reason": ""
}
```

Use `null` for `pr_number` on non-PR references. Require unique reference IDs, unique `(kind, commits)` pairs, known canonical bug IDs for fixes/duplicates, nonempty reasons for duplicates/non-defects, and no unclassified entries in the final document.

- [ ] **Step 4: Implement bounded merged-PR ingestion**

`fetch_pr_history.py` uses `urllib.request` with a fixed `User-Agent: themis-assurance-inventory`, 100 items/page, 15-second timeout, and pagination until a short page. `GITHUB_TOKEN` is optional and read only from the environment. Persist only:

```python
{
    "number": item["number"],
    "merge_commit_sha": item["merge_commit_sha"],
    "head_sha": item["head"]["sha"],
    "title": item["title"],
    "merged_at": item["merged_at"],
}
```

Filter `merged_at is not None`, validate 40-hex SHAs, sort by PR number, and open output with mode `x`. Print only the merged count.

- [ ] **Step 5: Implement deterministic Git consolidation**

Use these read-only queries:

```bash
git log --all --format=%H%x09%P%x09%s
git log --all --format=%H -- ':(glob)**/*_test.go' ':(glob)**/*test.mjs' ':(glob)**/*test.ps1'
```

Select commits whose subjects match `fix|bug|regression|defect` case-insensitively, commits represented by merged PR head/merge SHAs, and commits touching tests. Emit `commit`, `pull_request`, and `regression_test` reference kinds as applicable. Every generated reference starts `unreviewed`; generation never silently marks a fix verified.

- [ ] **Step 6: Generate the real snapshot without network-dependent tests**

```bash
python verification/fetch_pr_history.py --output verification/merged-prs.json
python verification/inventory_references.py --prs verification/merged-prs.json --output verification/reference-inventory.json
python -m unittest -v verification/test_inventory_references.py
```

Expected: deterministic files, offline tests passing, and only a reference count printed. Network failure stops before curation; do not retry in a tight loop.

- [ ] **Step 7: Commit tooling before manual classification edits**

```bash
git add verification/reference-inventory.schema.json verification/fetch_pr_history.py verification/inventory_references.py verification/validate_references.py verification/test_inventory_references.py verification/merged-prs.json verification/reference-inventory.json
git commit -m "test: inventory merged PR and regression references"
```

### Task 3: Classify Every Reference and Reconcile Bug Identity

**Files:**
- Create: `verification/curate_wave0_references.py`
- Modify: `verification/reference-inventory.json`
- Modify: `verification/bug-ledger.json`

**Interfaces:**
- Produces zero `unreviewed` references.
- Preserves existing bug IDs and adds only originating defects with full commit/merge provenance.

- [ ] **Step 1: Write a failing completeness gate**

Add to `test_inventory_references.py`:

```python
def test_repository_inventory_is_fully_classified(self):
    result = subprocess.run(
        ["python", "verification/validate_references.py", "--references", "verification/reference-inventory.json", "--bugs", "verification/bug-ledger.json"],
        capture_output=True, text=True,
    )
    self.assertEqual(result.returncode, 0, result.stderr)
```

Run it and confirm failure on generated `unreviewed` references before curation.

- [ ] **Step 2: Apply deterministic known classifications**

`curate_wave0_references.py` must be idempotent and refuse ambiguous mappings. Classify the existing 33 ledger commits and their duplicates first. Apply these known post-baseline mappings:

| Reference | Classification |
| --- | --- |
| `2c9a69d12f971f165b47fa2421f02a8be8379ec0` | non-defect design history |
| `5cdebc10ae44649a900324be2d32ba9adcd7b457` | non-defect verification inventory |
| `7b7fdafb045436fd357ac95d414966bfe2e3aa99` | non-defect verification implementation |
| `915c7ae72377f1977f262156b8a2866b659a20b9` | non-defect verification merge |
| `810d3682af9f07b0ca06fc655ff766219d4dc706` | originating browser navigation-context fix |
| `4afd1dc058ab8fdc754526ac4f16e0b70a5f9068` | merge reference for the navigation-context fix |
| `2ca3dbf0af5a6e3bda55a0eb3210b51da8dc5760` | originating browser navigation-allowance fix |
| `78b9628bd9bda3f4fd0f964a9358d82474b2d547` | originating Management rule-name fix |

Add sequential bug entries:

```text
BUG-0034: browser; 810d368...; merge 4afd1dc...; navigation context must survive redirects; deferred to Wave 1 browser model-based verification.
BUG-0035: browser; 2ca3dbf...; session navigation allowances require bounded lifetime/count; deferred to Wave 1.
BUG-0036: management; 78b9628...; events must resolve current rule identity/name rather than stale temporary names; deferred to Wave 1.
```

Inspect every remaining reference diff and merged-PR metadata. Mark feature/docs/verification-only references `non_defect` with a content-safe reason; map real fixes to an existing bug or create the next sequential originating bug. Do not infer defect status solely from a title.

- [ ] **Step 3: Reconcile existing deferred entries without promoting them**

Keep installer, SIC, Pipelock, and multi-subsystem entries deferred with their explicit subsystem-wave reason. Keep `BUG-0032` specified/deferred because E0 prompt markers cannot verify semantic quality. `BUG-0006` remains incomplete until its Management/Behavior portions receive Wave 1 evidence. `BUG-0033` may become verified only after Task 4 executes its properties and its synthetic counterexample artifacts are contained and available.

- [ ] **Step 4: Verify zero unclassified references and commit**

```bash
python verification/validate_references.py --references verification/reference-inventory.json --bugs verification/bug-ledger.json
python verification/validate_ledger.py --bugs verification/bug-ledger.json --registry verification/invariant-registry.json
git add verification/curate_wave0_references.py verification/reference-inventory.json verification/bug-ledger.json
git commit -m "test: classify historical assurance references"
```

Expected: both validators exit 0; no bug is promoted solely because its classification changed.

### Task 4: Execute Properties and Promote Only Reproducible Assurance

**Files:**
- Create: `verification/run_evidence.py`
- Create: `verification/promote_evidence.py`
- Create: `verification/test_run_evidence.py`
- Create: `verification/counterexamples/INV-ENV-002-001.json`
- Create: `verification/counterexamples/INV-ENV-002-001.md`
- Modify: `verification/invariant-registry.json`
- Modify: `verification/bug-ledger.json`

**Interfaces:**
- `run_evidence.py --output PATH` executes `go test -count=1 -json ./themis` once and records passed test identities/source commit/environment.
- `achieved_level(invariant: dict, report: dict) -> str` returns the highest justified level or raises `ValueError`.
- `promote_evidence.py --report PATH` updates achieved levels only when every registered property passed and required domain/proof evidence exists.

- [ ] **Step 1: Write failing evidence-runner tests**

Test with synthetic Go JSON event lines:

```python
def test_missing_registered_property_fails(self):
    report = {"passed_tests": ["TestOne"], "source_commit": "a" * 40}
    with self.assertRaises(ValueError):
        achieved_level({"assurance_target": "E1", "property_tests": ["TestMissing"], "proof_artifacts": []}, report)


def test_e2_requires_domain_and_passed_tests(self):
    invariant = {"assurance_target": "E2", "property_tests": ["TestDomain"], "finite_domain": None, "proof_artifacts": []}
    with self.assertRaises(ValueError):
        achieved_level(invariant, {"passed_tests": ["TestDomain"]})


def test_external_e3_log_does_not_earn_e3(self):
    invariant = {"assurance_target": "E3", "property_tests": ["TestSink"], "proof_artifacts": ["../tlc.txt"]}
    self.assertEqual(achieved_level(invariant, {"passed_tests": ["TestSink"]}), "E1")
```

- [ ] **Step 2: Verify RED**

```bash
python -m unittest -v verification/test_run_evidence.py
```

Expected: missing-module/function failures.

- [ ] **Step 3: Implement bounded Go JSON evidence**

Run from `agent/` with a 300-second timeout. Parse each stdout JSON event and collect `Test` names whose `Action` is `pass`; ignore package-level pass events. Store only:

```json
{
  "schema_version": "assurance-evidence-v1",
  "source_commit": "full-git-head",
  "source_fingerprint": "sha256-of-sorted-agent-go-files-and-registry-bytes",
  "environment": "go-test-json-v1",
  "command": "go test -count=1 -json ./themis",
  "budget": "checked-in deterministic generated and exhaustive tests",
  "passed_tests": ["sorted unique test names"]
}
```

Compute `source_fingerprint` by hashing sorted repository-relative path bytes, NUL separators, and file bytes for every `agent/**/*.go` file plus `verification/invariant-registry.json`; this binds evidence to the exact tested source even before a commit. Create the output parent directory and open the report with mode `x`.

On timeout/nonzero exit, print at most the final 2,000 output characters and write no success report. Output uses mode `x`.

- [ ] **Step 4: Implement conservative achieved-level calculation**

For each invariant:

1. Require every `property_tests` name in `passed_tests`.
2. E0 remains E0.
3. E1/E2 can achieve target only with passed tests; E2 also requires its published nonempty finite domain.
4. E3 requires internal model/config/output artifacts with recorded SHA-256 and pinned command/environment. Otherwise cap achieved assurance at E1 when its Go properties pass.
5. Populate `execution_evidence` from the successful report; E0 receives an empty array.
6. Never promote a bug to verified unless every linked invariant has approved review and achieved E1+.

- [ ] **Step 5: Preserve the synthetic envelope counterexample**

Copy the existing minimized `INV-ENV-002-001` JSON/Markdown artifacts from the approved verification-results location into the two repository paths after checking they contain only synthetic event data. Update `BUG-0033` to those contained paths. If the source artifacts are unavailable, leave `BUG-0033` implemented and record the missing-counterexample reason instead of marking it verified.

- [ ] **Step 6: Execute and promote**

```bash
python verification/run_evidence.py --output verification/evidence-report.json
python verification/promote_evidence.py --report verification/evidence-report.json
python verification/validate_ledger.py --bugs verification/bug-ledger.json --registry verification/invariant-registry.json
```

Expected: all registered Go properties pass; E1/E2 achieved levels reflect executed evidence; the E3 sink target does not become achieved E3 without valid pinned artifacts.

- [ ] **Step 7: Commit**

```bash
git add verification/run_evidence.py verification/promote_evidence.py verification/test_run_evidence.py verification/invariant-registry.json verification/bug-ledger.json verification/counterexamples verification/evidence-report.json
git commit -m "test: record achieved assurance execution evidence"
```

### Task 5: Coverage Report, CI Gate, and Full Verification

**Files:**
- Create: `verification/coverage_report.py`
- Create: `verification/test_coverage_report.py`
- Modify: `verification/test_schemas.mjs`
- Modify: `verification/run_pilot.py`
- Modify: `.github/workflows/verification.yml`

**Interfaces:**
- Produces non-sensitive counts by subsystem, bug status, target assurance, and achieved assurance.
- `coverage(bugs: list[dict], invariants: list[dict], references: list[dict]) -> dict` returns the closed report fields below.
- CI fails on unclassified references, unsupported achieved assurance, failed registered properties, or missing proof artifacts.

- [ ] **Step 1: Write failing coverage tests**

Use small synthetic ledgers and assert exact counts:

```python
def test_coverage_separates_target_and_achieved(self):
    report = coverage(
        bugs=[{"subsystem": "browser", "status": "deferred"}],
        invariants=[{"assurance_target": "E3", "assurance_achieved": "E1"}],
        references=[{"classification": "originating_fix"}],
    )
    self.assertEqual(report["assurance_target"], {"E3": 1})
    self.assertEqual(report["assurance_achieved"], {"E1": 1})
    self.assertEqual(report["unclassified_references"], 0)
```

- [ ] **Step 2: Verify RED**

```bash
python -m unittest -v verification/test_coverage_report.py
```

Expected: missing coverage module failure.

- [ ] **Step 3: Implement deterministic reporting**

Output only:

```json
{
  "schema_version": "assurance-coverage-v1",
  "source_commit": "full-git-head",
  "bugs_total": 0,
  "bug_status": {},
  "subsystems": {},
  "assurance_target": {},
  "assurance_achieved": {},
  "reference_classifications": {},
  "unclassified_references": 0,
  "blank_deferrals": 0,
  "critical_high_counterexamples": 0
}
```

Sort keys and refuse to write over an existing report. Do not include symptoms, URLs, endpoint IDs, prompts, or ledger bodies.

- [ ] **Step 4: Wire static validation and CI artifacts**

Add the new schema to `test_schemas.mjs`. Add all new unit tests and reference validation to `run_pilot.py static`. In `.github/workflows/verification.yml`, run:

```bash
python verification/validate_references.py --references verification/reference-inventory.json --bugs verification/bug-ledger.json
python verification/run_evidence.py --output "$RUNNER_TEMP/verification-results/evidence.json"
python verification/coverage_report.py --references verification/reference-inventory.json --bugs verification/bug-ledger.json --registry verification/invariant-registry.json --output "$RUNNER_TEMP/verification-results/coverage.json"
```

Upload both reports with:

```yaml
- uses: actions/upload-artifact@v4
  with:
    name: assurance-wave0-${{ github.run_id }}
    path: ${{ runner.temp }}/verification-results
    if-no-files-found: error
```

CI executes evidence; it does not rewrite achieved levels during the job.

- [ ] **Step 5: Run complete local verification sequentially**

```bash
python -m unittest -v verification/test_validate_ledger.py verification/test_inventory_references.py verification/test_run_evidence.py verification/test_coverage_report.py verification/test_run_pilot.py
python verification/validate_references.py --references verification/reference-inventory.json --bugs verification/bug-ledger.json
python verification/validate_ledger.py --bugs verification/bug-ledger.json --registry verification/invariant-registry.json
node verification/test_schemas.mjs
python verification/run_pilot.py static
python verification/run_evidence.py --output verification/final-evidence-report.json
python verification/coverage_report.py --references verification/reference-inventory.json --bugs verification/bug-ledger.json --registry verification/invariant-registry.json --output verification/final-coverage-report.json
```

Expected: every command exits 0. Inspect coverage explicitly: no unclassified references, no blank deferrals, no unsupported achieved E3, and no verified bug linked only to E0 evidence.

- [ ] **Step 6: Review the release diff and commit**

```bash
git diff --check
git status --short
git add verification/coverage_report.py verification/test_coverage_report.py verification/test_schemas.mjs verification/run_pilot.py .github/workflows/verification.yml verification/final-evidence-report.json verification/final-coverage-report.json
git commit -m "ci: publish repository assurance coverage"
```

Stop after Wave 0. Prepare Wave 1 only after owner review of the committed inventory, achieved-assurance report, unresolved deferrals, and any counterexamples. No production deployment or live-model evaluation is part of this plan.
