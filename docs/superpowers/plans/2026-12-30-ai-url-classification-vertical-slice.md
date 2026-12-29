# AI Unknown-URL Processing Vertical Slice Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show verified-unknown public URLs progressing through bounded evidence acquisition and asynchronous AI category suggestions, with mandatory human review before publication.

**Architecture:** Management records authenticated endpoint-originated unknown hosts without delaying verdict responses. A separate Go service acquires static public webpage evidence; a Management broker calls a pinned OpenAI-compatible `url.classification.v1` skill and persists jobs/suggestions. A new AI URL Review console exposes candidates, jobs, errors, suggestions, and approval/rejection.

**Tech Stack:** Node.js 26, Go 1.26, `golang.org/x/net/html`, React 19/TypeScript, AJV, existing Management persistence and reviewed URL publication.

## Global Constraints

- Synchronous URL verdict latency and response shape remain unchanged.
- Record only SIC-authenticated, verified-`unknown` public host candidates; exclude admin/synthetic lookups, provider failures, paths, queries, fragments, credentials, and IP/private/local destinations.
- Raw webpage text, prompts, endpoint associations, credentials, and model response bodies never enter ordinary logs/events.
- Worker concurrency 2, candidate cap 10,000, pending-job cap 1,000, at most two transient retries, and zero raw-content retention by default.
- AI can only suggest or abstain. Adult content, gambling, phishing, malware, and every other category require human approval.
- No automatic publication, online training, fine-tuning, navigation blocking authority, or production deployment without separate explicit approval.

---

### Task 1: Verified-Unknown Candidate Recorder and Authenticated Route

**Files:**
- Create: `management/server/url_candidates.mjs`
- Create: `management/server/url_candidates.test.mjs`
- Create: `management/server/url_candidate_routes.test.mjs`
- Modify: `management/server/index.mjs`
- Modify: `management/package.json`
- Modify: `management/package-lock.json`

**Interfaces:**
- Produces `recordUnknownCandidate(store, { url, endpointID, providerVersion }, now?): { candidate: object|null, changed: boolean }`.
- Produces `listURLCandidates(store): { revision: number, entries: object[] }`.
- Uses `tldts.parse(host).domain` for registrable-domain grouping.

- [ ] **Step 1: Write candidate privacy and deduplication tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { recordUnknownCandidate } from './url_candidates.mjs'

test('verified unknown is host-only, deduplicated, and endpoint associations are bounded', () => {
  const store = {}
  const first = recordUnknownCandidate(store, { url: 'https://www.example.co.uk/path?private=1#fragment', endpointID: 'WIN11-A', providerVersion: 'v1' }, () => '2026-12-30T00:00:00Z')
  assert.equal(first.changed, true)
  assert.equal(first.candidate.host, 'www.example.co.uk')
  assert.equal(first.candidate.registrable_domain, 'example.co.uk')
  assert.equal(JSON.stringify(store).includes('private=1'), false)
  const second = recordUnknownCandidate(store, { url: 'https://www.example.co.uk/other', endpointID: 'WIN11-B', providerVersion: 'v1' })
  assert.equal(second.candidate.occurrence_count, 2)
  assert.equal(second.candidate.endpoint_count, 2)
})

test('private, local, credential-bearing, and IP destinations are excluded', () => {
  for (const url of ['http://127.0.0.1/', 'https://localhost/', 'https://user:pass@example.com/', 'https://service.internal/']) {
    const store = {}
    assert.equal(recordUnknownCandidate(store, { url, endpointID: 'WIN11-A', providerVersion: 'v1' }).candidate, null)
    assert.equal(store.url_classification_candidates, undefined)
  }
})
```

- [ ] **Step 2: Run candidate tests to verify RED**

Run: `node --test server/url_candidates.test.mjs`
Expected: FAIL because `url_candidates.mjs` does not exist.

- [ ] **Step 3: Implement bounded candidate state**

```js
import { randomUUID } from 'node:crypto'
import { parse as parseDomain } from 'tldts'
import { normalizePublicLabelHost } from './url_label_enrichment_state.mjs'

export function recordUnknownCandidate(store, input, now = () => new Date().toISOString()) {
  const parsed = new URL(input.url)
  if (parsed.username || parsed.password || !['http:', 'https:'].includes(parsed.protocol)) return { candidate: null, changed: false }
  const host = normalizePublicLabelHost(parsed.hostname)
  if (!host || !input.endpointID) return { candidate: null, changed: false }
  const state = store.url_classification_candidates ||= { revision: 0, entries: [], associations: {} }
  let entry = state.entries.find((item) => item.host === host && !['resolved', 'expired'].includes(item.state))
  const at = now()
  if (!entry) {
    if (state.entries.filter((item) => !['resolved', 'expired'].includes(item.state)).length >= 10000) return { candidate: null, changed: false }
    entry = { candidate_id: `urc-${randomUUID()}`, host, registrable_domain: parseDomain(host).domain || host, state: 'pending', first_seen_at: at, occurrence_count: 0, endpoint_count: 0, attempts: 0, analysis_revision: 0, last_error_class: '' }
    state.entries.push(entry)
  }
  const associations = state.associations[entry.candidate_id] ||= []
  if (!associations.includes(input.endpointID) && associations.length < 32) associations.push(input.endpointID)
  entry.endpoint_count = associations.length
  entry.occurrence_count += 1
  entry.last_seen_at = at
  entry.last_verified_unknown_at = at
  entry.provider_version = String(input.providerVersion || '').slice(0, 64)
  state.revision += 1
  return { candidate: structuredClone(entry), changed: true }
}

export function listURLCandidates(store) {
  const state = store.url_classification_candidates || { revision: 0, entries: [] }
  return { revision: state.revision, entries: structuredClone(state.entries) }
}
```

Install and lock `tldts` as a production dependency with `npm install tldts --save` from `management/`. In `/api/url-verdict/lookup`, use `endpointAuthorization` directly to retain mode/identity; after a successful validated verdict containing only `unknown`, record SIC-originated candidates and schedule persistence/work without awaiting either. Never call the recorder for admin Basic authentication or provider errors.

- [ ] **Step 4: Run recorder and route tests to verify GREEN**

Run: `node --test server/url_candidates.test.mjs server/url_candidate_routes.test.mjs server/url_verdict_routes.test.mjs`
Expected: PASS; admin and failure cases create no candidate and lookup responses remain unchanged.

- [ ] **Step 5: Commit Task 1**

```bash
git add management/server/url_candidates.mjs management/server/url_candidates.test.mjs management/server/url_candidate_routes.test.mjs management/server/index.mjs management/package.json management/package-lock.json
git commit -m "feat: record verified unknown URL candidates"
```

### Task 2: Sandboxed Static Webpage Evidence Service

**Files:**
- Create: `agent/themis/urlevidence/fetch.go`
- Create: `agent/themis/urlevidence/fetch_test.go`
- Create: `agent/themis/urlevidence/server.go`
- Create: `agent/cmd/themis-url-evidence/main.go`
- Create: `deploy/url-evidence.Dockerfile`
- Create: `deploy/url-evidence-entrypoint.sh`
- Create: `deploy/compose.url-classification.yaml`

**Interfaces:**
- Produces `Fetch(ctx context.Context, rawURL string) (Evidence, error)`.
- Evidence includes final URL, fetch status, title, language, bounded text, truncation, SHA-256, and extraction version; raw HTML is never returned.

- [ ] **Step 1: Write SSRF, redirect, limits, and static-extraction tests**

```go
func TestFetchRejectsPrivateAndCredentialDestinations(t *testing.T) {
    for _, raw := range []string{"http://127.0.0.1/", "http://[::1]/", "https://user:pass@example.com/", "https://service.internal/"} {
        if _, err := Fetch(context.Background(), raw); err == nil { t.Fatalf("unsafe destination accepted: %s", raw) }
    }
}

func TestFetchExtractsOnlyBoundedStaticText(t *testing.T) {
    server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "text/html")
        _, _ = io.WriteString(w, `<html><head><title>Synthetic fixture</title><script>alert(1)</script></head><body><h1>Safe heading</h1><p>Visible evidence.</p></body></html>`)
    }))
    defer server.Close()
    evidence := fetchPublicTestURL(t, server.URL)
    if evidence.Text != "Safe heading Visible evidence." || strings.Contains(evidence.Text, "alert") { t.Fatalf("unsafe extraction: %+v", evidence) }
    sum := sha256.Sum256([]byte(evidence.Text))
    if evidence.SHA256 != hex.EncodeToString(sum[:]) { t.Fatal("evidence digest mismatch") }
}
```

Use a test-only loopback dial override for the public-fixture test; production `Fetch` must always enforce public DNS/address checks.

- [ ] **Step 2: Run Go evidence tests to verify RED**

Run from `agent`: `../../tools/go/go/bin/go.exe test -count=1 ./themis/urlevidence`
Expected: FAIL because the package does not exist.

- [ ] **Step 3: Implement pinned-dial transport and static parser**

```go
type Evidence struct {
    FinalURL string `json:"final_url"`
    FetchStatus string `json:"fetch_status"`
    Title string `json:"title"`
    Language string `json:"language"`
    Text string `json:"text,omitempty"`
    Truncated bool `json:"truncated"`
    SHA256 string `json:"evidence_content_sha256"`
    ExtractionVersion string `json:"extraction_version"`
}

func publicIP(ip net.IP) bool {
    return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}
```

Implement DNS resolution/validation before every dial, pin the validated address while preserving Host/SNI, disable proxy/cookies/auth forwarding, revalidate at most 3 redirects, enforce normal TLS, cap decoded HTML at 1 MiB and extracted text at 64 KiB, and parse with `golang.org/x/net/html`. Return bounded status errors without response bodies. The authenticated HTTPS server accepts only the closed evidence request schema and never logs extracted text.

- [ ] **Step 4: Run package tests and build the container**

Run: `../../tools/go/go/bin/go.exe test -count=1 ./themis/urlevidence ./cmd/themis-url-evidence`
Expected: PASS.

Run from repository root: `docker build -f deploy/url-evidence.Dockerfile .`
Expected: image builds successfully with no host-published port in `compose.url-classification.yaml`.

- [ ] **Step 5: Commit Task 2**

```bash
git add agent/themis/urlevidence agent/cmd/themis-url-evidence deploy/url-evidence.Dockerfile deploy/url-evidence-entrypoint.sh deploy/compose.url-classification.yaml
git commit -m "feat: add sandboxed URL evidence service"
```

### Task 3: Pinned Skill Gateway and Durable AI Jobs

**Files:**
- Create: `skills/url.classification.v1/SKILL.md`
- Create: `management/server/url_classification_gateway.mjs`
- Create: `management/server/url_classification_gateway.test.mjs`
- Create: `management/server/url_classification.mjs`
- Create: `management/server/url_classification.test.mjs`
- Create: `schemas/observability/v1/url-classification-result.schema.json`
- Modify: `management/server/index.mjs`
- Modify: `deploy/management.Dockerfile`
- Modify: `observability/tools/validate.mjs`

**Interfaces:**
- Produces `classifyURLEvidence(input, env?): Promise<Result>` with a pinned skill/model and structured-output validation.
- Produces `URLClassificationBroker` with `start()`, `submit(candidate)`, `list()`, `summary()`, and `close()`.
- Job states: `pending`, `fetching`, `analyzing`, `suggested`, `abstained`, `failed`, `cancelled`, `approved`, `rejected`.

- [ ] **Step 1: Write gateway refusal and broker asynchronous tests**

```js
test('invalid categories, false evidence claims, and prompt injection cannot publish', async () => {
  const gateway = createGatewayFixture({ categories: ['not-a-category'], analysis_mode: 'webpage_content', fetch_status: 'success' })
  await assert.rejects(() => gateway.classify(validEvidence()), /invalid classification/)
  assert.equal(gateway.publications(), 0)
})

test('candidate returns to queue before deferred evidence and inference complete', async () => {
  const fixture = createDeferredBrokerFixture()
  await fixture.submit(validCandidate())
  assert.equal(fixture.job().state, 'pending')
  fixture.releaseEvidence()
  fixture.releaseModel()
  await fixture.close()
  assert.equal(fixture.job().state, 'suggested')
  assert.equal(fixture.persistedRawText(), '')
})
```

- [ ] **Step 2: Run gateway and broker tests to verify RED**

Run: `node --test server/url_classification_gateway.test.mjs server/url_classification.test.mjs`
Expected: FAIL because gateway and broker do not exist.

- [ ] **Step 3: Implement pinned inference and durable job transitions**

```js
export async function classifyURLEvidence(input, env = process.env) {
  const endpoint = new URL(env.THEMIS_URL_CLASSIFICATION_MODEL_URL)
  const skill = await readFile(env.THEMIS_URL_CLASSIFICATION_SKILL_FILE || '/skills/url.classification.v1/SKILL.md', 'utf8')
  const response = await fetch(new URL('/v1/chat/completions', endpoint), {
    method: 'POST', signal: AbortSignal.timeout(30000),
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.THEMIS_URL_CLASSIFICATION_MODEL_TOKEN || ''}` },
    body: JSON.stringify({ model: env.THEMIS_URL_CLASSIFICATION_MODEL, temperature: 0, max_tokens: 512, response_format: { type: 'json_object' }, messages: [
      { role: 'system', content: skill },
      { role: 'user', content: JSON.stringify({ host: input.host, evidence: boundedEvidence(input) }) },
    ] }),
  })
  return validateClassificationResponse(await boundedJSONResponse(response))
}
```

The normative skill requires canonical taxonomy IDs, hostile-content treatment, webpage/metadata mode accuracy, suggestion/abstention only, and no tools or policy action. The broker rechecks current verdicts before fetch/inference, persists each state, limits workers to 2, retries only transient failures twice, and stores evidence digests/features but never raw extracted text or prompts. Management image copies the pinned skill into `/skills`.

- [ ] **Step 4: Run broker, gateway, and existing asynchronous tests to verify GREEN**

Run: `node --test server/url_classification_gateway.test.mjs server/url_classification.test.mjs server/url_label_enrichment.test.mjs server/url_label_enrichment_integration.test.mjs`
Expected: PASS; no synchronous inference and no raw evidence persistence.

- [ ] **Step 5: Commit Task 3**

```bash
git add skills/url.classification.v1/SKILL.md management/server/url_classification_gateway.mjs management/server/url_classification_gateway.test.mjs management/server/url_classification.mjs management/server/url_classification.test.mjs management/server/index.mjs schemas/observability/v1/url-classification-result.schema.json deploy/management.Dockerfile observability/tools/validate.mjs
git commit -m "feat: add asynchronous AI URL classification jobs"
```

### Task 4: AI URL Review Console and Governed Publication

**Files:**
- Create: `management/server/url_classification_routes.mjs`
- Create: `management/server/url_classification_routes.test.mjs`
- Create: `management/src/AIUrlReview.tsx`
- Create: `management/tests/ai-url-review-ui.test.mjs`
- Modify: `management/src/App.tsx`
- Modify: `management/src/types.ts`
- Modify: `management/src/api.ts`
- Modify: `management/server/reviewed_url_classifications.mjs`
- Modify: `management/server/index.mjs`

**Interfaces:**
- Produces admin APIs `GET /api/url-classification/candidates`, `GET /api/url-classification/jobs`, `PATCH /api/url-classification/suggestions/:id` with `approve` or `reject`.
- Approval reuses reviewed snapshot publication with `source=approved_ai`, reviewer/category corrections, and exactly one revision increment.

- [ ] **Step 1: Write approval/rejection and UI tests**

```js
test('approval alone publishes one AI-origin reviewed revision', async () => {
  const rejectedFixture = createSuggestedJobFixture()
  const rejected = await rejectedFixture.request('reject')
  assert.equal(rejected.status, 'rejected')
  assert.equal(rejectedFixture.publishedRevisions(), 0)
  const fixture = createSuggestedJobFixture()
  const approved = await fixture.request('approve', { corrected_categories: ['adult_content'], rationale: 'Human verified fixture evidence.' })
  assert.equal(approved.status, 'approved')
  assert.equal(fixture.publishedRevisions(), 1)
  assert.equal(fixture.reviewedEntry().source, 'approved_ai')
  assert.equal(fixture.reviewedEntry().suggestion_id, fixture.suggestionID())
})
```

The UI test asserts columns for host, candidate state, fetch state, model state, attempts, error class, suggested category, abstention, reviewer actions, and publication status. It also asserts pending AI jobs are visibly distinct from deterministic `unknown` events.

- [ ] **Step 2: Run route and UI tests to verify RED**

Run: `node --test server/url_classification_routes.test.mjs tests/ai-url-review-ui.test.mjs`
Expected: FAIL because review routes and console do not exist.

- [ ] **Step 3: Implement explicit human review and console**

```js
if (input.action === 'approve') {
  const pending = submitReviewed(store, { url: `https://${suggestion.host}/`, categories: corrected, comment: input.rationale, suggestion_id: suggestion.suggestion_id }, actor, 'approved_ai')
  const approved = changeReviewed(store, pending.id, 'approve', {}, actor)
  suggestion.status = 'approved'
  suggestion.reviewed_entry_id = approved.id
  await persist(store)
  await publisher.publish(store, persist)
}
```

Extend `submitReviewed` with an optional validated source parameter defaulting to `manual`; existing callers remain unchanged. Preserve `suggestion_id` only for `approved_ai` entries. Rejection and abstention never publish. Approval rechecks conflicts/current verdicts, stores reviewer/rationale/suggestion provenance, and supports existing revocation. Add an **AI URL Review** navigation item under Policy and use compact pill badges for candidate/job/fetch/model/publication states.

- [ ] **Step 4: Run review, publication, and UI build checks to verify GREEN**

Run: `node --test server/url_classification_routes.test.mjs server/reviewed_url_classifications.test.mjs server/reviewed_url_routes.test.mjs tests/ai-url-review-ui.test.mjs && npm run lint && npm run build`
Expected: PASS and successful build.

- [ ] **Step 5: Commit Task 4**

```bash
git add management/server/url_classification_routes.mjs management/server/url_classification_routes.test.mjs management/src/AIUrlReview.tsx management/tests/ai-url-review-ui.test.mjs management/src/App.tsx management/src/types.ts management/src/api.ts management/server/reviewed_url_classifications.mjs management/server/index.mjs
git commit -m "feat: add AI URL review and governed publication"
```

### Task 5: Full Verification and Disabled-Mode Release

**Files:**
- Modify only regression-tested fixes identified by the verification commands.

- [ ] **Step 1: Run complete candidate, evidence, inference, and review tests**

Run: `node --test server/url_candidates.test.mjs server/url_candidate_routes.test.mjs server/url_classification_gateway.test.mjs server/url_classification.test.mjs server/url_classification_routes.test.mjs && node --test tests/ai-url-review-ui.test.mjs`
Expected: all pass.

Run from `agent`: `../../tools/go/go/bin/go.exe test -count=1 ./themis/urlevidence ./cmd/themis-url-evidence ./themis ./internal/browserproto ./cmd/themis`
Expected: all pass.

- [ ] **Step 2: Run authoritative Management, Browser Sensor, and schema gates**

Run from `management`: `npm run lint && npm run build && npm --prefix ../observability run validate`
Run from `browser-extension`: `npm test`
Expected: all pass; Browser Sensor remains at 102/102.

- [ ] **Step 3: Verify disabled-mode deployment and synthetic end-to-end locally**

Start Management with `THEMIS_URL_CLASSIFICATION_ENABLED=0`; assert candidate recording and AI jobs are absent while deterministic/reviewed verdicts remain unchanged. Enable only the local synthetic stack and prove: immediate unknown response → candidate → static evidence → suggestion → no publication before approval → one reviewed revision after approval → revocation. Use reserved synthetic domains and local fixtures.

- [ ] **Step 4: Review exact release diff and stop before production**

Run: `git diff --check && git diff --stat && git status --short`
Confirm no raw evidence, credentials, generated installers, logs, data volumes, unrelated documents, or automatic-publication settings are included. Do not deploy the AI worker or enable production candidate collection without explicit owner approval.
