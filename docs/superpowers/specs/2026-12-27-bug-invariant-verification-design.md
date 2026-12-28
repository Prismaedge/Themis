# Bug-to-Invariant Verification and Counterexample Engineering Design

**Status:** PROPOSED for owner review; no implementation authorized by this document.
**Pilot:** Pure Go security boundaries, followed by independent subsystem programs.
**Repository baseline:** 32 historical bug-fix commits; 22 Go fuzz functions across 19 files; no unified bug-to-invariant ledger, property-testing library, or mutation gate.

## 1. Goal

Convert historical fixes and implicit contracts into generalized, executable invariants; find minimized counterexamples; exhaustively verify finite-state obligations; measure defect-detection strength with fixed mutation manifests; and add machine-checked models only where their proof claims can be stated honestly.

The program must reduce regression whack-a-mole without hardcoding one test per reported symptom. Historical examples become generators’ seeds and regression evidence, not the sole oracle.

## 2. Non-goals and claim boundaries

- No claim to discover every possible invariant or prove every behavior of the repository.
- No claim of 10× LLM accuracy, 10× latency improvement, or production readiness from static verification.
- No live model evaluation in the pilot.
- No production container, routing, deployment, installer, SIC, or configuration change in the pilot.
- No theorem-prover claim for an LLM’s semantic behavior.
- No implementation-level proof claim from tests, fuzzing, or a model that has not been proven equivalent to the Go implementation.
- No suppression of security findings or relaxation of existing v3 evaluation gates to improve metrics.

## 3. Assurance vocabulary

Every invariant receives exactly one highest achieved assurance level, while retaining all lower-level evidence:

| Level | Meaning | Permitted claim |
| --- | --- | --- |
| E0 | Historical example/regression test | This example is covered |
| E1 | Property test or fuzzing with shrinking | Sampled generated families produced no counterexample in the executed budget |
| E2 | Exhaustive finite-domain verification | Every input in the explicitly enumerated finite domain was checked |
| E3 | Bounded or unbounded machine-checked state-model verification | The stated model satisfies the stated property under the model’s assumptions |
| E4 | Machine-checked implementation proof or verified extraction | The implementation itself carries the stated proof, subject to the proof environment’s trusted base |

E1 is not called formal proof. E2 must publish the exact finite domain. E3 must publish model/code correspondence assumptions. E4 is outside the initial pilot.

## 4. Verification architecture

### 4.1 Bug-to-invariant ledger

Create a machine-readable ledger covering every historical fix commit, including merge commits only as references to their originating fix rather than duplicate bug identities.

Each ledger entry contains:

```json
{
  "bug_id": "BUG-0001",
  "fix_commits": ["full-commit-sha"],
  "subsystem": "semantic|event_envelope|evidence_sink|browser|management|url_verdict|sic|installer|other",
  "source_files": ["relative/path.go"],
  "symptom": "content-safe historical summary",
  "root_cause": "content-safe root-cause summary",
  "invariant_ids": ["INV-SEM-001"],
  "seed_tests": ["TestHistoricalExample"],
  "status": "discovered|specified|implemented|verified|counterexample|deferred",
  "deferred_reason": "",
  "counterexample_artifacts": []
}
```

No raw prompts, secrets, private keys, tokens, customer content, or production identifiers are added to the ledger.

### 4.2 Invariant registry

The registry is separate from bug history so one invariant can cover many bugs and one bug can require multiple invariants.

```json
{
  "invariant_id": "INV-ENV-001",
  "statement": "For every valid base event and metadata value, projecting the constructed v2 envelope to v1 preserves every base-event field and does not mutate either input.",
  "kind": "round_trip|validation|privacy|state_machine|parity|immutability|resource_bound|authorization",
  "generator": "validEventAndMetadata",
  "oracle": "baseEventEqualityAndInputSnapshots",
  "assurance_target": "E1",
  "finite_domain": null,
  "property_tests": [],
  "proof_artifacts": [],
  "mutation_manifest": "verification/mutation/pilot-manifest.json",
  "criticality": "critical|high|medium|low"
}
```

Statements must quantify over input families and avoid references to only one historical input.

### 4.3 Implicit-invariant discovery

Mine invariants from:

- Historical fix diffs and their tests.
- Existing fuzz functions and corpus files.
- Validation error branches and rejected-state tests.
- Serialization tags, JSON schemas, and round-trip code.
- Clone/copy functions and mutation-sensitive APIs.
- Authorization, signature, rollback, and revocation checks.
- State-machine lifecycle, retry, replay, recovery, and idempotency logic.
- Documentation phrases such as `must`, `never`, `always`, `immutable`, `unchanged`, and `observation-only`.
- Cross-adapter and cross-projection parity requirements.

Candidate invariants receive review status `proposed`; they are not treated as requirements until linked to source evidence and approved in the registry.

## 5. Pilot scope and proof obligations

### 5.1 Semantic adapter

| ID | Generalized invariant | Initial assurance |
| --- | --- | --- |
| INV-SEM-001 | Empty API style defaults to Ollama; only trimmed case-insensitive `ollama` and `openai` are accepted | E2 over normalized styles plus E1 arbitrary strings |
| INV-SEM-002 | Every accepted plaintext endpoint is local/private by the explicit endpoint policy; credentials, paths, queries, fragments, and unsupported schemes are rejected | E1 plus a complete URL-class matrix |
| INV-SEM-003 | OpenAI schema projection differs from the source schema only by removing `sensitive_categories.uniqueItems`; local validation still rejects duplicates | E1 deep-diff property |
| INV-SEM-004 | For arbitrary response envelopes and unique secret canaries, accepted results contain no canary and every error remains content-safe | E1 |
| INV-SEM-005 | Exactly one completed, nonempty, non-refused, bounded response is required; reasoning is rejected when disabled and never projected into analysis | E1 |
| INV-SEM-006 | Raw assessment fields survive detailed evaluation; abstention normalizes final intent without erasing independently supported risk | E1 plus E2 confidence/abstention boundary matrix |
| INV-SEM-007 | Every generated semantic finding remains observation-only and does not acquire enforcement authority | E1 |

### 5.2 Security Event Envelope v2

| ID | Generalized invariant | Initial assurance |
| --- | --- | --- |
| INV-ENV-001 | V1 projection preserves base-event fields and input snapshots for all valid generated events/metadata | E1 |
| INV-ENV-002 | Mutating projected decisions/findings does not mutate the envelope or original event | E1 |
| INV-ENV-003 | Content status and `content_inspected` agree across the complete status/boolean product | E2 |
| INV-ENV-004 | Analysis `requested` and status agree across the complete boolean/status product | E2 |
| INV-ENV-005 | Availability states require valid reasons; `observed_none` cannot be manufactured without inspection for finding/data fields | E2 states × inspection plus E1 strings |
| INV-ENV-006 | Marshaling adds no network/IP value fields and never duplicates evidence-only redacted content into metadata | E1 with schema traversal |
| INV-ENV-007 | Invalid bounded strings, control characters, unsupported enum values, and malformed base events are rejected without partial envelope output | E1 |

Nil versus empty slice canonicalization must be explicit. Exact projection equality is generated over canonical valid events; a separate documented property covers nil-to-empty normalization rather than hiding it inside equality.

### 5.3 Evidence sink

| ID | Generalized invariant | Initial assurance |
| --- | --- | --- |
| INV-SINK-001 | A nil decorator emits byte-equivalent legacy event JSON for every generated valid event | E1 |
| INV-SINK-002 | A configured decorator is called exactly once and its payload replaces only the wire body | E1 |
| INV-SINK-003 | Every decorator error produces zero HTTP requests and a content-safe error | E1 |
| INV-SINK-004 | Authorization/content-type behavior is preserved for arbitrary non-secret test tokens and payloads | E1 |
| INV-SINK-005 | Sink recording never mutates the input event | E1 |

### 5.4 Machine-checked sink state model

The pilot includes one explicit E3 candidate rather than treating E1/E2 as mathematical proof:

- Model the sink as `Ready`, `Decorating`, `Sending`, `Failed`, and `Complete` states.
- Specify that decorator failure cannot reach `Sending` before a new record/reset.
- Specify exactly one decoration attempt per record and at most one HTTP send per successful decoration.
- Model-check these safety properties and preserve any counterexample trace.
- Compare generated Go sink traces with the model using E1 state-machine tests.

This E3 result applies to the state model. Trace comparison supports correspondence but does not prove that all Go behavior is captured by the model. The proof toolchain and version must be pinned before execution; installing it requires separate owner approval. If no toolchain is approved, the E3 deliverable remains explicitly incomplete rather than being relabeled as proof.

## 6. Generators and oracles

Use Go’s standard testing/fuzz packages and deterministic pseudo-random generators in ordinary property tests. Avoid a new runtime dependency.

Generators must support:

- Valid canonical events with nonnil slices, optional metadata, bounded UTF-8 strings, findings, and correlation groups.
- Invalid generic mutations: unknown enum, missing required state, coverage contradiction, overlong/control string, and malformed correlation.
- URL classes: userinfo, path, query, fragment, unsupported scheme, loopback, private/public IP, allowed Docker DNS name, and arbitrary host strings.
- Unique synthetic canaries inserted into prompts, response bodies, refusal/reasoning fields, headers, and errors.
- Semantic assessments spanning every label/risk/category/sensitivity/movement/rationale and confidence boundaries around 0, 0.35, and 1.
- HTTP sink decorators that return valid payloads, mutated payloads, or arbitrary errors while counting calls and requests.

Oracles must derive from independent contracts, not from the implementation’s output copied into an expected value. Fuzz failures use Go’s minimization and are copied into synthetic regression seeds only after minimization.

## 7. Generic mutation engineering

### 7.1 Manifest-first measurement

Before adding new properties, generate and freeze a pilot mutation manifest. The same manifest is used for baseline and final runs; adding mutants after seeing scores is prohibited.

Each manifest entry records:

```json
{
  "mutation_id": "MUT-000001",
  "file": "agent/themis/semantic_http.go",
  "operator": "comparison_negation|boolean_negation|boundary_increment|boundary_decrement|assignment_swap|validation_call_removal|clone_removal",
  "source_sha256": "full-source-hash",
  "ast_location": "stable AST path",
  "status": "pending|killed|survived|uncompilable|timeout|infrastructure_error|equivalent",
  "equivalence_review": ""
}
```

### 7.2 Mutation execution

- Apply exactly one syntax-directed mutation in a disposable source copy.
- Never mutate the original worktree or production source.
- Discard uncompilable mutants from the score but report them separately.
- Run focused tests with bounded timeouts and then the complete affected package for survivors.
- Treat infrastructure errors as unknown, never as killed.
- Review every surviving mutant as either a missing property or a genuinely equivalent mutation.
- Equivalence exclusions require written review; they cannot be used silently to inflate scores.

### 7.3 Tooling boundaries

Implement syntax-directed transformations using Go’s `go/ast`, `go/parser`, `go/token`, and `go/format`. Orchestration uses Python’s standard library and temporary directories under the workspace. No production binary imports mutation tooling.

## 8. “10×” measurement

The primary target is defect-detection strength, not a guaranteed performance or model-quality multiplier.

Publish both:

```text
kill_rate = killed_non_equivalent_mutants / executable_non_equivalent_mutants
survivor_reduction = baseline_survivors / final_survivors
```

Rules:

- Baseline and final runs use the identical frozen manifest.
- If final survivors are zero, report `all executable non-equivalent mutants killed`, not an infinite ratio.
- Target at least 10× fewer surviving non-equivalent mutants when the baseline population makes that meaningful.
- If the baseline is too small for a 10× ratio, require zero unresolved critical/high survivors instead of inflating the metric.
- Also report absolute counts, equivalent mutants, timeouts, infrastructure errors, and invariant coverage so the ratio cannot hide weaknesses.
- Never enlarge the mutant population after seeing baseline results merely to manufacture a 10× number.

## 9. Counterexample lifecycle

1. Capture a synthetic failing input and affected invariant.
2. Minimize it with the fuzzer/shrinker.
3. Confirm reproducibility independently of test ordering and random seed.
4. Sanitize any accidental sensitive data before persistence.
5. Record the artifact and ledger status `counterexample`.
6. Add a failing generalized property before implementation changes.
7. Implement the smallest root-cause fix after separate owner approval.
8. Re-run the property, complete package, exhaustive obligations, mutation manifest, and existing evaluation contracts.
9. Preserve both the counterexample and resolution evidence.

A counterexample is a successful verification result, not something to delete or hide.

## 10. File layout for the pilot

```text
verification/
  bug-ledger.json
  bug-ledger.schema.json
  invariant-registry.json
  invariant-registry.schema.json
  validate_ledger.py
  run_pilot.py
  mutation/
    pilot-manifest.json
agent/cmd/themis-mutate/
  main.go
  main_test.go
agent/internal/mutate/
  mutate.go
  mutate_test.go
agent/themis/
  semantic_property_test.go
  semantic_exhaustive_test.go
  event_envelope_property_test.go
  event_envelope_exhaustive_test.go
  event_envelope_sink_property_test.go
```

Generated reports, mutants, and counterexamples containing sensitive data must remain outside committed source. Synthetic minimized counterexamples may be committed only after privacy review.

## 11. CI and execution policy

- Pull requests run ledger validation, ordinary property tests, exhaustive enum checks, and existing package tests.
- Native Go fuzzing and the complete mutation manifest run as bounded verification jobs, not unbounded CI processes.
- Long fuzz sessions require explicit budgets and persisted corpora/results.
- No Daimon scheduled task is created by this design.
- Production services and live models are not CI dependencies.
- Machine-checked model tooling, if later approved, receives its own pinned toolchain and separate proof artifact contract.

## 12. Expansion after the pilot

Each subsystem receives a separate design and plan:

1. **Browser/Management:** model-based chronology, correlation, restart recovery, idempotency, duplicate suppression, and availability projection.
2. **URL verdicts:** cache TTL/staleness, unknown behavior, atomic feed update, rollback, review precedence, and fail-open/fail-closed configuration.
3. **SIC/signing:** signature verification, chain trust, rotation, revocation, rollback, and anti-downgrade state machines.
4. **Installers/Windows:** proxy restoration, ACL/trust-store transitions, upgrade/uninstall ordering, and failure recovery using Windows-native tests.
5. **Pipelock core:** unify existing fuzz coverage with the ledger and mutation gate rather than rewriting its extensive suite.

## 13. Acceptance criteria for the pilot

- All 32 historical fixes are represented in the ledger, with merge/fix duplicates resolved.
- Every pilot bug maps to at least one generalized invariant.
- Every pilot invariant has an independent generator/oracle or an explicit finite-domain checker.
- Every finite-domain obligation publishes and exhaustively checks its complete domain.
- The sink state model receives an E3 model-check result or minimized model counterexample; lack of an approved proof toolchain leaves this deliverable explicitly incomplete.
- Every counterexample follows the lifecycle above.
- Baseline/final mutation results use the same frozen manifest and publish all classifications.
- Zero unresolved critical/high surviving mutants remain in the pilot.
- Existing Go tests, race checks, builds, and CI pass.
- No live model, production change, or v3 gate modification occurs.
- The final report distinguishes E0–E4 evidence and does not claim universal completeness or automatic 10× product improvement.
