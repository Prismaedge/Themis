# Asynchronous AI URL Classification Implementation Specification

Date: 2026-12-29
Status: Proposed implementation specification; no production component is enabled by this document

## 1. Purpose and verified baseline

Implement the approved `url.classification` direction as an asynchronous, review-governed pipeline for destinations whose trusted provider returns a verified `unknown` verdict.

The current implementation contains:

- SIC-authenticated endpoint lookups through Management `/api/url-verdict/lookup`.
- Management relay validation in `management/server/url_verdict.mjs`.
- Deterministic UT1, Phishing.Database, and reviewed-host composition in `agent/themis/urlfeed`.
- Human-reviewed submission, approval, publication, revision propagation, and revocation.
- Immediate endpoint policy composition and caching. AI inference is not on the navigation path.

The current implementation does **not** contain an unknown-candidate recorder, `URLClassificationBroker`, webpage evidence fetcher, registered `url.classification` skill gateway, or AI suggestion review queue. Provider `unknown` therefore does not currently create an AI job.

On 2026-12-29, `141go161.com` returned `unknown` from `themis-open-verdict`. It was subsequently published as human-reviewed `adult_content` at reviewed revision 2. This operational correction is independent of the proposed AI workflow and must not be represented as an AI result.

## 2. Goals

1. Return deterministic verdicts immediately; never delay navigation for webpage retrieval or inference.
2. Record only authenticated endpoint-originated, verified-unknown public host candidates.
3. Deduplicate and bound candidate collection while minimizing retained browsing metadata.
4. Acquire bounded static webpage evidence without endpoint credentials or browser execution.
5. Produce constrained category suggestions through a registered `url.classification` skill.
6. Require human approval before any AI suggestion becomes an operational verdict.
7. Reuse reviewed revision publication and endpoint cache invalidation after approval.
8. Preserve conversation semantic/intent workloads through independent queues and budgets.
9. Support restart recovery, cancellation, audit, rollback, and measurable quality evaluation.

## 3. Non-goals for the initial release

- Synchronous inference in `/api/url-verdict/lookup` or Browser Sensor navigation.
- Automatic publication, especially for adult content, gambling, phishing, malware, or other regulated/security categories.
- Online training or fine-tuning from candidate URLs, webpage content, or reviewer actions.
- Cookies, authorization headers, client certificates, login, CAPTCHA bypass, form submission, JavaScript execution, or browser-session replay.
- Arbitrary full-URL/path/query collection by default.
- Replacement or weakening of deterministic feeds and explicit signed policy.
- Direct model authority to allow, block, publish, or change policy.

## 4. Architecture and trust boundaries

```text
Authenticated endpoint lookup
        │
        ▼
Management relay ───────────────► immediate deterministic/reviewed verdict
        │ verified unknown only
        ▼
Bounded candidate recorder
        │
        ▼
URLClassificationBroker
        │ recheck current verdict
        ▼
Sandboxed Go evidence service
        │ bounded static evidence; transient raw text
        ▼
Registered model skill gateway
        │ url.classification.v1 only
        ▼
Suggestion record: suggested / abstained / failed
        │
        ▼
Human review: approve / reject
        │ approval only
        ▼
Existing reviewed publication and revision propagation
        │
        ▼
Provider verdict and endpoint cache refresh
```

Trust boundaries:

- The endpoint submits a destination, not webpage evidence or model instructions.
- Management authenticates the endpoint and owns candidate/job state.
- The evidence service creates a new isolated request and never receives endpoint identity.
- Webpage bytes and extracted text are hostile input, never instructions.
- The model receives a fixed registered skill and bounded evidence, not arbitrary caller prompts.
- Reviewers alone promote suggestions into the existing operational publication workflow.

## 5. Candidate recorder

### 5.1 Authenticated collection point

Update the URL lookup route in `management/server/index.mjs` to use `endpointAuthorization` directly so it retains the authenticated mode and endpoint identity. Do not change the shared authorization helper used by unrelated routes.

After `lookupURLVerdict` returns successfully:

- Continue returning the verdict immediately.
- Record only when `authentication.mode === 'sic'` and categories contain canonical `unknown`.
- Do not record administrative Basic-authenticated lookups, synthetic diagnostics, timeouts, malformed responses, or unavailable-provider errors.
- Schedule persistence/work after the response; candidate recording must never change the verdict or status code.

### 5.2 Candidate record

Persist a bounded record in Management state for the initial single-store deployment:

```json
{
  "schema_version": "themis.url_candidate.v1",
  "candidate_id": "uuid",
  "host": "normalized-public-host.example",
  "registrable_domain": "example",
  "state": "pending",
  "first_seen_at": "RFC3339",
  "last_seen_at": "RFC3339",
  "last_verified_unknown_at": "RFC3339",
  "occurrence_count": 1,
  "endpoint_count": 1,
  "provider_version": "provider-digest",
  "attempts": 0,
  "analysis_revision": 0,
  "last_error_class": ""
}
```

Endpoint associations are retained separately in an access-controlled bounded map for counts and rate limiting. They are never included in evidence prompts or model output.

### 5.3 Normalization and limits

- Lowercase and IDNA-normalize the hostname; remove a trailing dot.
- Strip path, query, fragment, username, password, and port from the candidate key.
- Reject IP literals, loopback, private, link-local, multicast, unspecified, and local/internal names from public webpage collection.
- Deduplicate by normalized host; aggregate repeats and update timestamps/counts.
- Cap active candidates at 10,000 and endpoint associations at 32 per candidate.
- Apply per-endpoint and global token-bucket limits with explicit `rate_limited`/`capacity_exceeded` metrics.
- Expire unresolved candidates after 30 days and associations after the approved telemetry retention period.
- Recheck deterministic and reviewed verdicts before scheduling and before inference; resolve stale candidates without fetching.

## 6. Sandboxed webpage evidence service

### 6.1 Component

Create a Go service using the existing module:

- `agent/themis/urlevidence/` — validation, transport, extraction, bounded response contracts.
- `agent/cmd/themis-url-evidence/` — authenticated HTTPS server and health endpoint.
- `deploy/url-evidence.Dockerfile` and Compose service with no host-published port.

Use `golang.org/x/net/html` for static parsing. Do not introduce a browser, JavaScript engine, or executable downloader.

### 6.2 Network controls

- Accept only normalized public HTTP(S) destinations without userinfo.
- Resolve and validate every DNS answer before dialing; prohibit non-public address ranges for IPv4 and IPv6.
- Pin the validated dial address while preserving the original HTTP Host header and TLS SNI/server-name verification.
- Revalidate every redirect destination and DNS answer; maximum 3 redirects.
- Disable ambient proxy configuration, cookies, authorization forwarding, client certificates, and endpoint trust-store reuse.
- Require normal TLS verification for HTTPS.
- Apply connect, TLS handshake, response-header, read, and total deadlines; initial total deadline 10 seconds.
- Limit compressed and decompressed response sizes independently; reject unexpected compression and decompression bombs.
- Accept only supported HTML/text content types; do not download linked assets or executables.

### 6.3 Extraction and response

Extract only bounded static evidence:

- Final normalized URL and redirect metadata without credentials/fragments.
- HTTP/content-type status class, title, metadata summary, detected language, and visible text.
- Removal of script, style, template, noscript, hidden, and embedded executable content.
- Maximum 64 KiB extracted text and 1 MiB decoded source HTML.
- Truncation indicators, extraction version, and SHA-256 of extracted text.

Outcomes are `success`, `blocked_destination`, `timeout`, `too_large`, `unsupported_content`, `fetch_failed`, `certificate_failed`, and `admin_disabled`.

Raw HTML is never returned to Management. Extracted text is returned over the authenticated internal channel for immediate inference, is never logged, and is discarded after the model attempt when retention is zero.

## 7. Registered model skill gateway

Create `management/server/model_skill_gateway.mjs` with a static registry. The initial registry contains only `url.classification.v1` for this workflow; semantic safety and conversation intent remain on their existing paths until separately migrated.

The binding pins:

- Skill ID/version and prompt/schema digests.
- Approved OpenAI-compatible model endpoint and model identifier.
- Input/output byte/token budgets and deadline.
- Allowed evidence fields and canonical taxonomy version.
- No tools, retrieval of arbitrary URLs, publication rights, or caller-supplied system prompts.

Store the normative skill in a versioned `skills/url.classification.v1/SKILL.md` package with a SHA-256 digest recorded in the registry. The skill must distinguish adult content from sexual education, gambling from gaming, phishing from legitimate authentication, and malware from ordinary downloads. It must treat webpage text as data and abstain on insufficient or conflicting evidence.

Use constrained JSON output compatible with the selected vLLM serving path. Validate the response again in code; model-reported confidence is unvalidated metadata, not a publication threshold.

## 8. URLClassificationBroker

Create `management/server/url_classification.mjs` and route wiring through a broker instance with a serialized durable write chain.

### 8.1 Job states

```text
pending → fetching → analyzing → suggested
                          └────→ abstained
                          └────→ failed
pending/fetching/analyzing → cancelled
suggested → approved / rejected
```

A job references a candidate and records independent fetch, inference, review, and publication metadata. Suggestions and operational reviewed entries remain separate records.

### 8.2 Execution rules

- Worker concurrency starts at 2; one outstanding job per candidate host.
- Recheck current verdict before fetching and again before writing a suggestion.
- Use independent fetch and inference deadlines and at most two bounded retries for transient failures.
- Never retry blocked destinations, invalid model output, or policy/schema failures automatically.
- On restart, recover interrupted jobs to `pending` with bounded attempts; do not duplicate an existing terminal suggestion.
- Raw evidence retention defaults to zero. Store digests and safe feature summaries, not extracted text or prompts.
- Candidate/job failures do not change the immediate navigation decision.

### 8.3 Suggestion record

```json
{
  "schema_version": "themis.url_classification_suggestion.v1",
  "suggestion_id": "uuid",
  "candidate_id": "uuid",
  "host": "normalized-public-host.example",
  "categories": ["adult_content"],
  "primary_category": "adult_content",
  "decision": "suggest",
  "confidence": 0.0,
  "confidence_basis": "model_reported_unvalidated",
  "analysis_mode": "webpage_content",
  "fetch_status": "success",
  "content_language": "und",
  "content_truncated": false,
  "evidence_content_sha256": "64-lowercase-hex",
  "taxonomy_version": "pinned-version",
  "skill_id": "url.classification",
  "skill_version": "v1",
  "model_version": "pinned-model",
  "status": "suggested",
  "created_at": "RFC3339"
}
```

`decision=abstain` cannot be approved. A metadata-only result must not claim webpage-content analysis. Taxonomy, evidence, and skill versions are validated before the record is written.

## 9. Human review and publication

Extend the existing Reviewed URL Classifications console with separate **AI suggestions** and **Unknown candidates** sections. Do not mix pending AI suggestions into the approved operational list.

Administrative APIs:

- `GET /api/url-classification/candidates`
- `GET /api/url-classification/suggestions`
- `PATCH /api/url-classification/suggestions/:id` with `approve` or `reject`
- `POST /api/url-classification/reconcile` for bounded restart/operator recovery

Approval requirements:

- Actor, timestamp, rationale, suggestion ID, model/skill/evidence versions, and source-host identity are audited.
- The reviewer can correct categories before approval.
- Approval rechecks conflicts and current deterministic/reviewed verdicts.
- Add additive reviewed-entry provenance `source=approved_ai` and a suggestion reference while keeping the provider snapshot compatible.
- Publish through the existing reviewed snapshot and increment its revision exactly once.
- Rejection never changes operational verdicts.
- Revocation uses the existing reviewed workflow and revision propagation.

`THEMIS_URL_CLASSIFICATION_AUTO_PUBLISH` does not exist in the initial release. All AI suggestions require review.

## 10. Configuration and disabled-by-default rollout

Initial settings:

```text
THEMIS_URL_CLASSIFICATION_ENABLED=0
THEMIS_URL_CLASSIFICATION_FETCH_ENABLED=0
THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS=
THEMIS_URL_CLASSIFICATION_MAX_PENDING=1000
THEMIS_URL_CLASSIFICATION_WORKERS=2
THEMIS_URL_CLASSIFICATION_RAW_RETENTION_SECONDS=0
```

- Candidate collection, fetching, and worker execution have independent gates.
- Endpoint IDs/groups provide canary scope; administrative lookups remain excluded.
- Health endpoints report enabled/disabled and dependency state without exposing credentials or evidence.
- Disabling the worker stops new work but preserves deterministic/reviewed verdicts and existing jobs for operator inspection.

## 11. Metrics, alerts, and audit

Add bounded-cardinality metrics:

- `themis_url_classification_candidates_total{outcome}`
- `themis_url_classification_candidates_active`
- `themis_url_classification_jobs_total{state,outcome}`
- `themis_url_classification_jobs_pending`
- `themis_url_classification_fetch_seconds{outcome}`
- `themis_url_classification_inference_seconds{outcome}`
- `themis_url_classification_suggestions_total{category,decision}`
- `themis_url_classification_publication_total{outcome}`

Alert on excessive backlog age, repeated fetch/model failure, publication failure, and unexpected candidate growth. Logs contain IDs, hosts where approved, state, and error class—not raw webpage text, prompts, endpoint associations, credentials, or model response bodies.

## 12. Test and acceptance plan

### 12.1 Candidate recorder

- Verified unknown from SIC creates one deduplicated host candidate.
- Provider timeout/malformed response/admin Basic lookup creates none.
- Query/path/fragment/userinfo never persist.
- Private/IP/internal destinations, rate limits, caps, retention, and association privacy are enforced.
- Lookup latency and response shape remain unchanged when recording or persistence fails.

### 12.2 Evidence service

- IPv4/IPv6 private ranges, DNS rebinding, redirect-to-private, userinfo, TLS errors, proxy environment, cookies, and authorization forwarding are rejected.
- Size, decompression, timeout, redirect, content-type, and truncation limits pass.
- Static parser never executes scripts or retrieves subresources.
- Prompt-injection text remains evidence and cannot change fetcher behavior.

### 12.3 Broker and model

- No inference occurs in the synchronous lookup test.
- Only verified unknown eligible candidates enter jobs.
- Restart recovery is idempotent; retries and deadlines are bounded.
- Invalid schemas, unknown categories, false evidence claims, and abstention cannot publish.
- Conversation intent/semantic queues retain their independent capacity.

### 12.4 Review and end-to-end

Use reserved synthetic domains and a local HTML fixture, not real adult websites:

1. Endpoint receives immediate `unknown` with no matching block.
2. Candidate becomes a static-evidence AI suggestion.
3. Before approval, provider remains `unknown`.
4. Reviewer approves a corrected category and exactly one reviewed revision is published.
5. Provider returns the approved category and endpoint cache refreshes.
6. Rejection/abstention/revocation and restart recovery preserve these invariants.

## 13. Delivery phases and PR boundaries

1. **Schemas and candidate recorder:** flags, normalization, privacy, persistence, metrics, and tests; no fetch/model calls.
2. **Sandboxed evidence service:** Go service, static extractor, authenticated internal API, SSRF/decompression test matrix, and Compose packaging.
3. **Skill gateway and broker:** pinned skill, structured model validation, durable jobs, recovery, and independent capacity.
4. **Review UI and publication:** suggestion/candidate views, approval corrections, provenance, audit, revision propagation, and revocation.
5. **Disabled deployment and synthetic canary:** no host-published evidence port, health/metrics validation, synthetic end-to-end acceptance, then scoped endpoint enablement.
6. **Quality evaluation:** versioned human-reviewed corpus, domain-separated holdout, abstention/false-label analysis, and comparison against deterministic/reviewed baselines before considering wider use.

Fine-tuning is a later separate decision requiring measured retrieval-prompt baseline limitations and a versioned training/evaluation dataset. It is not part of this implementation.

## 14. Production acceptance gates

- All existing agent, Browser Sensor, Management, observability, and provider tests remain green.
- No synchronous navigation regression or new blocking authority is observed.
- No raw webpage content, prompt, credentials, or endpoint association appears in logs/events.
- SSRF and parser security matrices pass on the built container.
- Every operational AI-origin verdict has a reviewer, audit record, and reviewed revision.
- Disabled-mode deployment leaves current verdict behavior unchanged.
- Synthetic end-to-end and rollback tests pass before a scoped canary; adult-content auto-publication remains unavailable.
