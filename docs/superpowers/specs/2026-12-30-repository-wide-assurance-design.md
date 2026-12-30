# Repository-Wide Bug-to-Invariant Assurance Design

**Status:** APPROVED for implementation planning; no production or implementation action is authorized by this document alone.

**Date:** 2026-12-30

**Baseline:** Existing pilot merged through PR #29; PR #35 CI passed but remains unmerged; production remains unchanged.

## 1. Purpose

Extend the existing bug-to-invariant pilot into a repository-wide assurance program. Classify every discoverable historical fix, generalize regression examples into executable properties, discover implicit contracts, exhaust finite domains where practical, machine-check critical state models, and preserve minimized counterexamples.

The program optimizes defect-detection strength and traceability. It does not promise that all software behavior is mathematically provable or that undiscovered bugs cannot exist.

## 2. Verified current baseline

At design time:

- `verification/bug-ledger.json` contains 33 bug references: 30 `deferred`, 2 `specified`, and 1 `implemented`.
- `verification/invariant-registry.json` contains 23 approved invariants: 14 E1, 7 E2, 1 E3, and 1 E0.
- Only `INV-SINK-002` has machine-checked proof artifacts.
- The ledger validator accepts the current documents, but keyword mining finds eight additional history references. Four are verification/documentation false positives; the remaining fix/merge references require classification.
- Keyword-only mining misses fixes whose commit or PR subjects do not contain `fix`, `bug`, `regression`, or `defect`.
- PR #35 adds endpoint allowlisting but is outside the current ledger and registry.

These facts establish incomplete coverage; no “every bug is verified” claim is permitted.

## 3. Audit universe and completeness boundary

The auditable universe consists of:

1. Every commit reachable from repository refs.
2. Every merged pull request and its originating commits.
3. Every regression/property/fuzz test and its source-history relationship.
4. Fix references in repository documentation and review artifacts.
5. Duplicate merge, cherry-pick, and branch references resolved to one originating defect where evidence supports it.

Inventory construction must not rely only on commit-subject keywords. PR titles/bodies and test additions are used to discover non-keyword fixes. Documentation, verification tooling, and feature commits that merely match keywords are excluded with a written reason.

“Complete inventory” means every discovered reference is classified as an originating fix, duplicate, non-defect change, or unresolved reference requiring review. It does not mean every defect in repository history can be known with certainty.

No raw prompts, secrets, private keys, tokens, customer data, production identifiers, or private browsing content enter the ledger or reports.

## 4. Assurance levels and claim discipline

Retain the approved E0–E4 vocabulary:

| Level | Evidence | Permitted claim |
| --- | --- | --- |
| E0 | Historical example | This example is covered. |
| E1 | Independent generated property/fuzzing with shrinking | The executed generated budget found no counterexample. |
| E2 | Published exhaustive finite domain | Every input in that exact domain was checked. |
| E3 | Pinned machine-checked state model | The stated model satisfies the stated property under its assumptions. |
| E4 | Machine-checked implementation proof or verified extraction | The implementation carries the stated proof subject to its trusted base. |

This program targets layered E1/E2/E3 assurance. E4 is outside the approved scope.

The registry must distinguish `assurance_target` from `assurance_achieved`. Target labels cannot be presented as results. E2 requires a reproducible finite-domain artifact; E3 requires a pinned toolchain, model/configuration hashes, command, result, and correspondence assumptions.

Implementation-trace comparison can support E3 correspondence but cannot prove that the model captures every Go or JavaScript behavior.

## 5. Architecture

### 5.1 Inventory and ledger reconciliation

Extend the existing ledger rather than replacing it. Each entry records originating fix commits, merge references, duplicates, subsystem, source evidence, content-safe symptom/root cause, linked invariants, status, deferral reason, and counterexample artifacts.

Statuses have strict meanings:

- `verified`: at least one approved generalized invariant covers the defect and its required evidence executed successfully.
- `counterexample`: a reproducible counterexample exists and is preserved.
- `deferred`: a specific technical or review reason prevents current closure.
- `discovered`, `specified`, and `implemented`: intermediate states only; none means verified.

No blank deferral or unreviewed exclusion is accepted.

### 5.2 Invariant registry and execution evidence

Separate desired assurance from achieved assurance. Link every invariant to:

- A quantified statement over an input family or state family.
- Independent generators and oracles.
- Property/exhaustive test identities.
- Source evidence and human review status.
- Executed artifacts, budgets, seeds where relevant, and environment identity.
- A frozen mutation manifest and criticality.

Oracles must derive from independent contracts. Copying implementation output into an expected value is prohibited.

### 5.3 Implicit-invariant discovery

Mine candidates from validation and rejection branches, authorization/signature checks, serialization and schema parity, clone/immutability boundaries, resource limits, retry/replay/recovery logic, lifecycle transitions, revocation/rollback rules, and normative documentation terms such as `must`, `never`, `always`, and `unchanged`.

Candidates begin as proposed and require human review before becoming approved requirements.

### 5.4 Counterexample engineering

Every counterexample follows this lifecycle:

1. Capture a synthetic failing input and invariant ID.
2. Minimize it with the available shrinker or a deterministic reducer.
3. Reproduce it independently of test order and random seed.
4. Sanitize it before persistence.
5. Add a failing generalized property before implementation changes.
6. Require separate owner approval for the root-cause fix.
7. Re-run focused, package, exhaustive, mutation, and existing contract checks.

A critical/high counterexample stops its affected wave. Counterexamples are successful assurance findings and must not be hidden or deleted to improve metrics.

### 5.5 Mutation measurement

Each wave freezes its mutation manifest before adding new properties. Baseline and final runs use identical entries. Infrastructure errors are unknown, not killed. Equivalent mutants require written review. No critical/high survivor may remain silently unresolved.

Report absolute killed/survived/equivalent/uncompilable/timeout counts and kill rate. Do not manufacture a 10× ratio by changing the population after seeing results.

## 6. Implementation waves

Each wave receives its own implementation plan, branch, tests, review, and commit checkpoints. Waves do not authorize production deployment.

### Wave 0: Complete inventory and evidence reconciliation

- Classify all current and newly discovered commit/PR/test references.
- Reconcile the 30 deferred ledger entries against existing invariants.
- Separate target and achieved assurance in the registry/schema.
- Validate E2 finite-domain and E3 proof artifacts.
- Publish machine-readable coverage by subsystem, status, and achieved assurance.
- Preserve all existing corpora, evaluation reports, and proof artifacts immutably.

Exit criteria: every discovered reference is classified; no blank deferral exists; achieved-assurance claims have executable evidence.

### Wave 1: URL classification, Management, and browser boundaries

This wave includes PR #35 as a dependency after its independent review/merge decision.

#### Endpoint scope and candidate recording

- E2 over explicit allowlist domains: empty, exact, duplicate, whitespace, invalid, wildcard, 32-entry, and 33-entry configurations.
- E1 over arbitrary configuration strings and endpoint identities.
- SIC-only candidate creation; administrative and provider-failure lookups never record candidates.
- Host-only normalization, public-destination eligibility, path/query/fragment/userinfo exclusion, deduplication, bounded associations, rate limits, and capacity bounds.

#### Durable AI job broker

Generated lifecycle sequences check:

- At most one outstanding job per candidate.
- At most three attempts and only bounded transient retries.
- Verdict rechecks occur before fetch and inference.
- Restart recovery is idempotent and does not duplicate terminal suggestions.
- Invalid model/evidence claims cannot produce suggestions.
- Raw webpage text, prompts, endpoint associations, and model response bodies never persist.
- Cancellation, failure, abstention, rejection, and approval states obey the declared transition graph.

#### Reviewed publication

- Only a current `suggested` result can be approved.
- Approval rechecks verdict/conflicts and increments the reviewed revision exactly once.
- Reviewer/category corrections and suggestion provenance are preserved.
- Rejection, abstention, invalid output, and failure never publish.
- Existing revocation remains authoritative.

#### Machine-checked state model

Add a pinned TLA+/TLC `UrlClassification` model covering candidate/job/review/publication states, bounded attempts, terminal idempotency, no unauthorized publication, and revision monotonicity. Publish finite model bounds and model/code correspondence assumptions. Compare generated implementation traces without claiming implementation equivalence.

#### Browser and Management

Generalize existing chronology, navigation continuation, duplicate suppression, correlation, worker reconstruction, availability projection, and restart recovery fixes. Use model-based sequences and independent oracles rather than replaying only historical URLs or event IDs.

Exit criteria: no unresolved critical/high counterexample or mutant; all invariants have executed evidence; no synchronous verdict or production behavior changed.

### Wave 2: Independent subsystem programs

Create separate approved designs/plans for:

1. SIC/signing: chain trust, rotation, revocation, rollback, anti-downgrade, and replay.
2. Windows installer/native host: ACL/trust/proxy transitions, upgrade/uninstall ordering, and recovery on Windows.
3. Pipelock core: unify its existing extensive fuzz suite with the ledger and mutation evidence rather than rewriting it.

These are not silently deferred inside Wave 1 and are not represented as verified before their own execution.

## 7. CI and execution policy

- Pull requests run ledger/schema validation, ordinary properties, exhaustive finite-domain checks, and affected package tests.
- Bounded native fuzzing, complete mutation manifests, and TLC run as separately approved/budgeted jobs.
- Long-running checks have explicit timeouts and persisted synthetic artifacts.
- Integration tests that start multiple Management processes use controlled concurrency or readiness windows based on observed startup behavior; assertions are not loosened to hide failures.
- No live model or production service is a verification dependency.
- No scheduled production task is created.

## 8. Acceptance metrics

Publish:

- Discovered/classified/duplicate/excluded/unresolved history-reference counts.
- Bug status counts by subsystem.
- Target versus achieved E0/E1/E2/E3 counts.
- Property/exhaustive/proof execution budgets and artifact hashes.
- Mutation absolute counts and survivor disposition.
- Counterexample count, minimization status, and resolution state.

Program success requires complete classification of the defined audit universe, no silent deferrals, reproducible achieved-assurance evidence, and no unresolved critical/high findings within completed waves. It does not require false claims of universal proof.

## 9. Change and production boundaries

- Keep PR #35 independent; its CI passed and its merge decision remains separate.
- Write this design on a dedicated documentation branch.
- Implement waves on reviewed branches descended from the appropriate main/PR dependency.
- Do not change production containers, routes, Compose files, installers, SIC configuration, model settings, or AI gates.
- Any production canary follows its own separately approved plan after the prerequisite scope change is merged and deployed.
