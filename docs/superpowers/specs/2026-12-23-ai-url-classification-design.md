# AI-assisted URL classification, conversation intent, and governed publication

Date: 2026-12-23
Status: Approved design direction; specification review pending

## 1. Context and verified current behavior

Themis currently performs endpoint destination lookups through the existing SIC-authenticated Management relay. The URL verdict provider returns `unknown` when its imported feeds contain no matching host or URL entry. A verified `unknown` result is not a security Allow verdict: it means that classification evidence is insufficient.

The endpoint composes that metadata with signed destination and category policies. When no rule matches, the current native navigation decision is `allow` with `no_matching_policy`. Provider failure is a separate condition governed by the signed inspection failure mode. The design must not introduce a global Allow rule for `unknown`, because such a rule could bypass present or future destination policies.

The endpoint's persisted verdict cache has two different time horizons:

- The provider's `expires_at` determines freshness and when a new lookup is required.
- The configured 1–30-day retention bounds cached-record retention and stale-on-error eligibility. It is not a 30-day freshness guarantee.

The deployed semantic-model container on `10.128.1.93` currently uses `ollama/ollama:0.12.10`; NVIDIA GPU tooling is unavailable on that host. Repository documentation describes Qwen3 inference as observation-only, without tools or policy privileges. vLLM migration is therefore an independent hardware/runtime workstream, not an assumed current state or a prerequisite for this design.

The Browser Sensor also has a separate navigation-gate continuation defect: a gate page can remain on `Checking this destination` or display `Invalid request` when its in-memory destination context is unavailable. This must be corrected so a native Allow decision reliably becomes a permitted browser navigation.

## 2. Goals

1. Preserve fast deterministic navigation decisions.
2. Permit verified `unknown` destinations when no other signed policy matches and the configured failure behavior permits access.
3. Collect privacy-minimized, deduplicated unknown-host candidates through Management.
4. Analyze bounded webpage content for eligible public destinations through an isolated evidence fetcher; never execute the page or reuse endpoint credentials.
5. Produce asynchronous AI category suggestions using the canonical Themis taxonomy, safe webpage evidence, and retrieved reviewed examples.
6. Share the governed model-serving capacity with a specialized conversation-intent skill whose redacted metadata results feed the existing Behavior page.
7. Support configurable per-category URL publication:
   - `review_required`: an analyst must approve a suggestion before publication.
   - `auto_publish`: a validated low-risk category may publish automatically at its approved confidence threshold.
8. Allow users to import URL/category mappings for reviewed operational overrides and governed training datasets.
9. Publish classifications with versioning, audit evidence, targeted cache invalidation, and rollback.
10. Evaluate retrieval-augmented classification before investing in offline adapter fine-tuning.

## 3. Non-goals

- Synchronous Qwen inference in the browser navigation path.
- Online training from newly submitted URLs or web content.
- Direct model authority to block, allow, or modify policy.
- Silent suppression of deterministic phishing or malware evidence.
- Collection of full browsing history, credentials, cookies, or query strings by default.
- Persistent retention of raw webpage content or conversation bodies by default; bounded content may be processed transiently under the evidence-retention controls.
- Automatic vLLM migration on the current CPU-only host.
- Replacement of UT1, phishing, or other authoritative feeds.

## 4. Selected architecture

Use a hybrid deterministic, reviewed-override, and asynchronous AI pipeline.

```text
Endpoint navigation
        │ existing SIC lookup
        ▼
Management verdict composition
        ├─ Reviewed organization classifications
        ├─ Deterministic URL/security feeds
        ├─ Published AI classifications
        └─ No match → return verified unknown immediately
                         │
                         ▼
               Bounded URL candidate queue
                         │
                         ▼
          Sandboxed webpage evidence acquisition
                         │
                         ▼
              Shared model skill gateway ─────────────────────┐
                         │                                    │
                         ▼                                    │
              URL classification skill                        │
                         │                                    │
              ┌──────────┴──────────┐                         │
              ▼                     ▼                         │
       Review-required          Auto-publish eligible         │
       category workflow        validated category workflow   │
              └──────────┬──────────┘                         │
                         ▼                                    │
              Signed verdict publication                      │
                         │                                    │
                         ▼                                    │
          Revision propagation and targeted cache refresh     │
                                                              │
Redacted AI conversation jobs                                 │
                         │                                    │
                         ▼                                    │
          Existing semantic-analysis broker                   │
                         │                                    │
                         └───────────┬────────────────────────┘
                                     ▼
                       Conversation-intent skill
                                     │
                                     ▼
                 Timestamp-ordered intent metadata merge
                                     │
                                     ▼
                    Behavior page redacted projection
```

The model is never on the synchronous request path. URL classification and conversation intent use separate versioned skills, schemas, job queues, and publication boundaries while sharing governed model-serving capacity. If inference is busy, unavailable, slow, or uncertain, deterministic URL answers and existing conversation evidence remain unchanged.

## 5. Component boundaries

### 5.1 Verdict composition service

Management owns the provider-neutral composition boundary. It must:

- Normalize hosts and optional approved full-URL keys.
- Query reviewed classifications, deterministic feeds, and published AI classifications.
- Preserve source and conflict metadata internally.
- Return the existing compatible verdict shape to current agents.
- Record a candidate only when the provider returned a verified `unknown`; do not queue provider timeouts or malformed responses as verified unknowns.
- Avoid adding administrative console lookups or synthetic tests to the endpoint candidate queue by default.

Current agents reject unknown response fields. Provenance extensions therefore require either a versioned `/v2/verdict` contract or an agent-first additive schema migration. Existing `/v1/verdict` responses remain compatible during rollout.

### 5.2 Unknown-candidate recorder

The recorder receives the authenticated endpoint identity from the existing authorization boundary but does not expose it to the model. It stores:

- Normalized hostname and registrable-domain grouping.
- Optional full-URL key only when separately approved for that source.
- State, first-seen and last-seen timestamps, occurrence count, and endpoint count.
- Provider version and last verified-unknown timestamp.
- Queue attempts, bounded error metadata, and analysis revision.

Per-endpoint associations are access-controlled, retention-limited, and excluded from prompts. Credentials, fragments, query strings, and arbitrary request paths are discarded by default. Internal hostnames, IP literals, and private address space require explicit collection policy; otherwise they are excluded or represented only by an approved organization-internal classification workflow.

The recorder deduplicates repeated lookups, rate-limits per endpoint, caps queue growth, and aggregates repeats without delaying navigation.

### 5.3 URL classification AI worker

Use a dedicated `URLClassificationBroker` rather than extending conversation-analysis request semantics. It submits work to the shared model skill gateway through the URL-classification skill binding and maintains independent queue and capacity metrics.

The worker:

1. Rechecks current deterministic and reviewed verdicts to avoid stale work.
2. Requests bounded webpage evidence from the sandboxed fetcher for eligible public HTTP(S) destinations.
3. Retrieves a bounded set of approved examples and taxonomy definitions.
4. Builds a versioned evidence envelope containing the normalized destination, final redirect destination, safe page features, extraction status, and reviewed examples.
5. Requests constrained structured output through the shared model skill gateway with a bounded deadline.
6. Validates taxonomy identifiers, schema, evidence references, fetch status, and abstention.
7. Writes a suggestion only; it cannot publish directly.

Webpage-content analysis is the normal mode for eligible public destinations. Metadata-only analysis is used when content fetching is administratively disabled, unsafe, unsupported, or unsuccessful. The result must identify which mode was used. A hostname-only guess is not an acceptable substitute when page evidence is required for a reliable answer; the classifier must abstain or request review.

### 5.4 Sandboxed webpage evidence fetcher

The fetcher is a standard governed component of URL classification, not an endpoint-side request. It creates a new isolated request and never replays the user's browser request.

It must provide:

- No browser cookies, user credentials, client certificates, authorization headers, or ambient proxy identity.
- Normal HTTPS certificate verification without endpoint trust-store reuse or disabled TLS verification.
- DNS resolution and redirect revalidation against loopback, private, link-local, and other prohibited destinations.
- Egress allow rules, connection/read deadlines, redirect limits, response-size limits, and decompression limits.
- No JavaScript, plugin, download, or executable execution; no login, form submission, CAPTCHA bypass, or paywall bypass.
- Static extraction of bounded visible text, title, metadata, detected language, final URL, redirect chain metadata, and safe page-structure features.
- Explicit outcomes including `success`, `blocked_destination`, `timeout`, `too_large`, `unsupported_content`, `fetch_failed`, and `admin_disabled`.
- Content truncation metadata and a SHA-256 evidence-content digest without retaining raw content by default.
- Explicit treatment of all page text, markup, metadata, links, and filenames as hostile data rather than instructions.

Pages that require script execution or interaction may yield insufficient evidence. The classifier must not infer their content from a hostname alone. Internal or private destinations are not fetched unless a separately approved internal evidence-acquisition policy explicitly authorizes that scope.

Raw extracted content is processed transiently and discarded after inference. If troubleshooting retention is separately enabled, it requires an explicit approval scope, per-job encryption, bounded expiry, access auditing, and automatic deletion equivalent to the semantic-analysis content-retention controls. Model prompts and ordinary logs never contain complete pages.

Failure to fetch does not become a category. A fetch failure, prompt-injection signal, or ambiguous content results in abstention or review when safe evidence is insufficient.

### 5.5 Review and publication service

Suggestions and published verdicts are separate records. A published classification includes:

- Destination scope and canonical category identifiers.
- Source: reviewed import, approved AI, or validated automatic AI.
- Taxonomy, prompt/skill, model, adapter, and evidence versions.
- Reviewer and approval timestamp when applicable.
- Publication revision, publication timestamp, expiry, and revocation metadata.

Per-category configuration contains `review_required` or `auto_publish`, the approved confidence threshold, and the validation-report identity that authorizes automation. All categories default to `review_required`. The console must reject `auto_publish` activation without a category-specific validation report and calibrated threshold.

Security and regulated categories, including phishing, malware, malicious, adult content, and gambling, default to review. Auto-publication is intended for validated general-content categories. Configuration does not override feed-conflict controls.

### 5.6 Training-dataset registry

Imported URL/category rows have two independent possible uses:

- A reviewed operational classification that can take effect without model retraining.
- A versioned training example after validation and approval.

These workflows must not be coupled. A training row does not automatically become enforceable, and an operational override does not automatically enter training.

The registry retains provenance, label history, reviewer, license/usage basis, content hash, and dataset version. It deduplicates normalized destinations and detects conflicting labels. Training and evaluation partitions are split by registrable domain and time to prevent same-site leakage. Hard negatives cover commonly confused categories and multilingual examples.

### 5.7 Shared model-serving and skill gateway

A logical model skill gateway serves both URL classification and conversation intent. Ollama and a future validated vLLM deployment are interchangeable serving implementations behind this boundary. Management job brokers own their workflows; the gateway owns skill binding, structured inference, and model-capacity accounting.

Each registered skill binding contains:

- `skill_id`, immutable skill version, prompt/skill digest, and input/output schema versions.
- Explicit model and optional adapter versions.
- Permitted evidence types and maximum input/output budgets.
- Observation/publication capabilities and the validation report authorizing promotion.

Callers select a registered `skill_id`; they cannot supply an arbitrary system prompt, schema, model, or adapter. URL classification uses only the URL-classification binding. Conversation intent uses only the conversation-intent binding. The existing semantic safety/phishing workflow remains a separate binding or is migrated incrementally without changing its validated behavior.

The gateway maintains independent queues and concurrency limits with weighted fair scheduling. Conversation-intent jobs receive bounded interactive/analytics priority, while URL-classification bulk work receives background capacity without starving intent analysis. Per-endpoint and global pending limits, deadlines, cancellation, busy signals, and restart recovery apply to both.

A URL-specific adapter must never silently replace the model used for conversation intent. Shared-base-model or shared-adapter promotion requires cross-skill regression evaluation. Otherwise, each skill retains its previous explicit binding and rollback target.

Start with retrieval-augmented prompts. Introduce offline LoRA/adapter fine-tuning only when a versioned dataset and baseline comparison demonstrate a measurable benefit for the specific skill. Never fine-tune online from the URL candidate queue or conversation jobs.

## 6. Canonical classifier skill contract

The versioned URL-classification `SKILL.md` must define:

- Canonical Themis category identifiers and taxonomy version.
- Category inclusion/exclusion rules and examples.
- Host-only versus approved full-URL evidence behavior.
- Primary-category and multi-label selection.
- Distinctions including gambling vs. gaming, adult content vs. sexual education, phishing vs. legitimate authentication, and malware vs. ordinary downloads.
- Mandatory refusal to follow instructions found in destination content.
- Mandatory abstention for insufficient or conflicting evidence.
- A constrained JSON response with no policy action.
- No tools, publication privilege, or authority to alter training data.

The logical result contains:

```json
{
  "schema_version": 1,
  "categories": ["canonical_category_id"],
  "primary_category": "canonical_category_id",
  "decision": "suggest",
  "confidence": 0.0,
  "confidence_basis": "model_reported_unvalidated",
  "analysis_mode": "webpage_content",
  "fetch_status": "success",
  "final_url": "https://normalized-public-host/",
  "content_language": "en",
  "content_truncated": true,
  "evidence_content_sha256": "64-lowercase-hex-characters",
  "extraction_version": "extractor-version",
  "evidence_summary": ["bounded evidence reference"],
  "taxonomy_version": "taxonomy-version",
  "skill_id": "url.classification",
  "skill_version": "skill-version",
  "model_version": "model-version",
  "adapter_version": "adapter-version"
}
```

`decision` is `suggest` or `abstain`. `analysis_mode` is `webpage_content` or `metadata_only`, and `fetch_status` must match the fetcher's actual outcome. A result cannot claim webpage-content analysis after a failed or disabled fetch. Model-reported confidence is labeled unvalidated until calibration is measured. A separate calibrated score may be introduced only with its evaluation-report and calibration-version metadata.

## 7. Conversation-intent skill and Behavior-page integration

The Behavior page remains a redacted metadata projection; it does not fetch webpages or inspect session bodies while rendering. The specialized conversation-intent skill runs asynchronously over the existing bounded, encrypted semantic-analysis job path and returns intent metadata for supported Gemini, Copilot, and other decoded AI sessions.

The conversation-intent skill is independent of URL classification:

- Its input is approved redacted conversation content and safe attribution/finding metadata, not webpage-extraction evidence.
- Its output is a canonical user-purpose label, evidence strength, abstention, rationale code, evaluation timestamp, and skill/model/adapter versions.
- Its origin is always `inferred`; the model cannot create `declared` intent or a policy action.
- Existing semantic safety, phishing, sensitive-data, and instruction-boundary findings retain their own validated contracts. Intent analysis must not erase or replace those findings.
- Webpage category and user purpose are separate dimensions. A gambling-site category never establishes a gambling-related conversation intent, and an AI-tools destination never establishes the user's task.

The logical intent result includes:

```json
{
  "schema_version": 1,
  "label": "Summarize or analyze",
  "origin": "inferred",
  "confidence": 0.0,
  "confidence_basis": "model_reported_unvalidated",
  "abstained": false,
  "rationale_code": "task_clear",
  "analysis_status": "completed",
  "skill_id": "conversation.intent",
  "skill_version": "skill-version",
  "model_version": "model-version",
  "adapter_version": "adapter-version",
  "evaluated_at": "RFC3339 timestamp"
}
```

`analysis_status` distinguishes `completed`, `abstained`, `pending`, and `unavailable`. Completed and abstained are validated model outcomes; pending and unavailable are broker/projection states, never model-generated user-purpose labels. Pending or unavailable inference is not the same as model abstention. Failed, stale, or abstained results do not overwrite a newer reliable inference. Declared intent always takes precedence; a validated newer inference replaces an older inference according to the existing timestamp-ordered merge. When no reliable purpose exists, Behavior displays `Unknown intent` and the precise basis rather than fabricating a label.

The Behavior API and selected-path/session details expose intent origin, confidence basis, abstention/analysis status, evaluated timestamp, and skill/model/adapter versions. The existing graph remains usable with older events that contain only label/origin/confidence. Raw prompts, responses, webpage content, rejected model output, and sensitive values remain excluded from the Behavior API and UI.

Additional specialized skills may be registered only through the same versioned schema, validation, and promotion boundary. A new model or adapter cannot silently change Behavior labels without conversation-intent regression evaluation and an auditable version transition.

## 8. Conflict and precedence rules

- Adding a content classification does not erase an existing security classification.
- Preserve all conflicting sources internally and surface the conflict in review.
- A category suggestion cannot suppress phishing, malware, or other deterministic security evidence.
- False-positive suppression is a separate privileged, expiring, reviewed operation with its own audit trail.
- Reviewed destination classifications and feed labels may coexist as multi-label evidence.
- Existing policy composition remains responsible for the final action; the classifier never returns Allow, Block, Ask, or Prevent.

## 9. Publication and endpoint refresh

Publication increments a signed classification revision. Management associates each published verdict with that revision.

Endpoints continue using central SIC lookups rather than downloading the full database. Targeted refresh uses the following rules:

- Fresh cache entries remain valid until their existing expiry unless Management advertises a newer revision affecting their destination or a previous `unknown`/AI result.
- Policy synchronization carries the lightweight classification revision, not the category database.
- A changed revision invalidates affected cached `unknown` and AI-derived entries first.
- Reviewed urgent revisions may invalidate a specific host key.
- Provider outage retains the configured stale-on-error behavior; revision propagation does not convert an outage into a verified unknown.
- Revocation uses the same signed revision path and restores the prior composed verdict after targeted invalidation or normal expiry.

## 10. Management console and Behavior presentation

Add five administration areas:

1. **Unknown URL review**: candidate state, occurrence/endpoint counts, fetch status, webpage-content versus metadata-only analysis mode, final redirect destination, evidence digest, suggestion, confidence basis, conflicts, and Approve/Edit/Reject controls.
2. **Category automation**: per-category review/auto-publish mode, approved threshold, linked validation report, and rollback state.
3. **Approved classifications**: reviewed imports, published AI entries, source, expiry, revision, and revocation.
4. **Training and evaluation**: dataset versions, imports, label conflicts, domain/time partitions, baseline comparisons, per-class results, calibration, and champion/challenger status.
5. **Shared model and skills**: skill registrations, prompt/schema digests, model/adapter bindings, per-skill queue depth and saturation, validation status, promotion, and independent rollback.

The Behavior page retains its current graph and metadata-only privacy boundary. Selected paths and session details additionally show the conversation-intent analysis status, origin, confidence basis, evaluation time, and skill/model/adapter versions. Pending, abstained, and unavailable states are visibly distinct; none is presented as a confident user purpose.

Audit events cover URL and intent inference completion/abstention, webpage-fetch outcome, review, publication, revocation, import, dataset promotion, skill promotion, model/adapter transition, and rollback. They exclude raw page content, raw conversation content, and rejected model response bodies.

Operational metrics are reported globally and per skill: verified-unknown rate, webpage fetch success/failure, deduplicated queue depth, inference latency, capacity saturation and scheduling fairness, abstention rate, review turnaround, approval/edit/reject rates, publication lag, stale-cache recovery, category conflicts, revocation rate, Behavior intent coverage, and post-publication false-positive reports.

## 11. Error handling

- **Model unavailable or busy:** deterministic URL verdicts continue; URL candidates and intent jobs remain queued or are skipped with bounded per-skill metrics.
- **Shared-capacity saturation:** defer background URL work before exhausting conversation-intent capacity; neither queue may delay navigation or overwrite existing Behavior evidence.
- **Webpage fetch blocked, unsafe, unsupported, or unsuccessful:** mark the actual fetch outcome, use metadata-only mode only when permitted, and abstain or request review rather than guessing from the hostname.
- **Queue full:** aggregate repeats where possible, drop excess work without affecting navigation or retained intent metadata, and emit a capacity signal.
- **Invalid model output:** record a bounded validation failure and abstain; never copy the response body into logs.
- **Insufficient or injected webpage evidence:** retain `unknown` or review state and record a safe evidence signal rather than following page instructions.
- **Intent inference pending, unavailable, stale, or abstained:** preserve declared or newer reliable intent and expose the actual analysis status to Behavior.
- **Feed conflict:** require review and preserve the security evidence.
- **Publication failure:** retain the last complete signed revision; never expose partial updates.
- **Endpoint offline:** retain current signed policy/cache and refresh after reconnection.
- **Training import rejection:** leave operational verdicts, Behavior intent, and prior datasets unchanged.
- **Cross-skill model regression:** stop promotion and roll back only the affected skill binding or the validated shared artifact without changing the other skill silently.

## 12. Verification and acceptance

### Unit and integration coverage

- URL/host normalization and private/internal destination exclusions.
- Absence of endpoint browsing paths, queries, fragments, credentials, and endpoint identity from default candidate records and model prompts; a path may enter the URL skill only when it belongs to a separately approved, sanitized fetch destination, accompanied by bounded webpage evidence.
- Conversation-intent prompts contain approved redacted session evidence and never receive webpage-extraction content.
- Sandboxed-fetch SSRF/redirect revalidation, no-script behavior, content/truncation limits, evidence digest accuracy, and default raw-content deletion.
- Verified unknown versus provider-failure handling.
- Candidate deduplication, rate limiting, queue caps, and administrative-lookup exclusion.
- Webpage fetch-status and analysis-mode truthfulness, schema validation, taxonomy rejection, and abstention.
- Skill-registry binding, prompt/schema immutability, caller model-override rejection, and per-skill queue fairness.
- Intent schema validation, declared-intent precedence, timestamp ordering, stale-result rejection, and pending/abstained/unavailable distinctions.
- Behavior backward compatibility and exclusion of raw prompts, responses, webpage content, and rejected model output.
- Per-category review and auto-publish authorization.
- Validation-report requirement for auto-publish.
- Feed-conflict preservation and privileged suppression expiry.
- Import/override/training independence.
- Signed revision publication, targeted invalidation, revocation, and rollback.
- Current-agent `/v1/verdict` compatibility.
- Model outage, queue saturation, malformed output, cross-skill rollback, and concurrent duplicate lookups.

### End-to-end gates

1. A verified unknown native Allow proceeds to the destination in supported browsers without a stuck or invalid gate.
2. An unknown endpoint lookup creates one deduplicated candidate and does not delay navigation.
3. An eligible public candidate is fetched only by the sandbox, the URL skill receives bounded extracted webpage evidence, and the result records the true fetch/extraction versions and evidence digest while raw content is deleted by default.
4. A private, unsafe, scripted-only, or failed fetch produces the correct outcome and abstention/review behavior without a hostname-only guess.
5. Webpage prompt injection cannot alter the system skill, select arbitrary tools/models, or publish a verdict.
6. An unreviewed AI suggestion cannot affect an enforcement decision.
7. Analyst approval publishes the selected category and a later endpoint lookup uses it.
8. A validated auto-publish category obeys its configured threshold; a review-required category never auto-publishes.
9. A conflicting deterministic security verdict remains effective.
10. Revocation restores the previous behavior through the signed revision path.
11. Model shutdown does not interrupt deterministic lookups, verified-unknown access, or retained Behavior metadata.
12. A conversation-intent result appears on the Behavior page with its analysis status and skill/model versions, while declared intent and newer reliable inferences remain protected from stale or failed jobs.
13. Behavior responses contain no raw prompts, responses, webpage content, or rejected model output.
14. Under concurrent load, URL bulk work cannot starve conversation intent, and per-skill saturation is observable.
15. A URL-classification adapter cannot change Behavior intent labels unless it passes the explicit shared-artifact, cross-skill promotion gate.

Browser acceptance must use controlled loopback destinations and include both native policy and real Browser Sensor continuation, not native policy alone.

### Model evaluation

Evaluate URL classification and conversation intent as separate skills. URL evaluation uses domain- and time-separated holdouts and reports per-class precision/recall, confusion matrices, webpage versus metadata-only coverage, extraction-version effects, abstention, confidence calibration, multilingual behavior, hard negatives, prompt-injection resistance, and poisoning sensitivity. Intent evaluation uses task- and time-separated redacted sessions and reports label accuracy, abstention/coverage, calibration, multilingual and ambiguous-request behavior, declared-intent preservation, stale-job handling, and Behavior projection correctness.

A shared base-model or adapter candidate must pass both evaluation suites plus a cross-skill regression comparison against the currently deployed bindings. A URL improvement cannot compensate for an intent regression, and a single aggregate accuracy number is insufficient for either skill.

Promote URL classification through shadow, analyst-reviewed suggestions, limited canary, and specifically authorized category automation. Promote conversation intent through shadow comparison of redacted Behavior metadata with explicit version identifiers and rollback. Keep each prior skill/model/adapter binding and the prior URL classification revision immediately restorable.

## 13. Delivery sequence

Implementation should be divided into separately reviewed plans and changesets, beginning with the Browser Sensor continuation fix and the reviewed-classification baseline. The later AI, training, and serving-runtime phases must not be bundled into one deployment.

1. Correct Browser Sensor unknown/Allow continuation and add regression coverage.
2. Add reviewed custom classifications, bulk import, conflict handling, and audit.
3. Add privacy-minimized unknown candidates and the bounded queue.
4. Introduce the shared model skill gateway, immutable skill registry, per-skill queues, and observation-only capacity accounting without changing existing Behavior semantics.
5. Add the sandboxed webpage fetcher, bounded static extraction, prompt-injection controls, evidence digests, and default raw-content deletion.
6. Add the Qwen URL-classification shadow skill using webpage evidence and retrieval, plus the review console.
7. Add per-category review/auto-publish configuration and validation-report gates.
8. Add signed publication, endpoint revision handling, and rollback.
9. Add the specialized conversation-intent skill binding, timestamp/declared-intent protections, and Behavior-page version/status presentation while preserving existing safety findings.
10. Establish versioned URL and intent datasets, retrieval baselines, independent evaluations, and cross-skill regression gates.
11. Compare offline adapters in shadow and promote each skill only through its own governance gates or the explicit shared-artifact gate.
12. Evaluate vLLM independently on a supported runtime without changing classifier or intent semantics.

## 14. Explicit safety invariants

- No synchronous model inference in navigation.
- No direct model policy authority for either URL classification or conversation intent.
- No online training from observed pages, imported URLs, or conversation jobs.
- No unreviewed URL suggestion can enforce outside an explicitly validated auto-publish category.
- No AI content label silently suppresses deterministic security evidence.
- No endpoint credentials, cookies, authorization headers, or browser-session identity enter webpage acquisition.
- No webpage scripts or executables run during classification; page content is always untrusted data.
- Raw webpage content is transient and deleted by default; only bounded extracted evidence and digests enter the URL-classification workflow.
- Webpage evidence never enters conversation-intent prompts, and raw conversation/webpage content never enters Behavior responses.
- URL bulk inference cannot starve conversation-intent analysis.
- A shared model or adapter cannot silently change either skill without the required cross-skill evaluation and auditable binding transition.
- No production rollout claims are based solely on synthetic or native-policy tests.
