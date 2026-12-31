# Synthetic Single-Endpoint AI URL Canary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove one explicitly allowlisted endpoint can progress a benign verified-`unknown` public URL through candidate recording, static evidence, and AI suggestion/abstention without any automatic publication or change to operational verdicts.

**Architecture:** Add a deny-by-default endpoint allowlist before collection. Keep collection and worker rollout separate: first record a candidate with the worker disabled, then enable the worker and re-trigger the same host so the persisted candidate receives a job. Use `https://example.com/` as the benign public fixture; reject any suggestion during this synthetic canary and leave the reviewed revision unchanged.

**Tech Stack:** Node.js 26, React 19/TypeScript, Go 1.26, Docker Compose, existing SIC authentication, existing reviewed URL publication, OpenAI-compatible vLLM.

## Global Constraints

- Production baseline: `10.128.1.93`, `/home/tsupport/Themis`, Management commit `8fb378a163f3d3002451ab3043356c3d9f240a16`.
- Starting gates are exactly `THEMIS_URL_CLASSIFICATION_ENABLED=0` and `THEMIS_URL_CLASSIFICATION_FETCH_ENABLED=0`; every rollback returns to these values.
- Canary endpoint: `NGHKPC1002`. Empty, missing, malformed, or over-32-entry allowlists deny all collection; wildcards are not supported.
- Synthetic public fixture: `https://example.com/`. Do not start unless a preflight admin lookup returns exactly `['unknown']`.
- No automatic publication, online training, fine-tuning, policy action, or real-user browsing content is part of this canary.
- A suggested category is rejected by the human reviewer. An abstention receives no review action. The operational verdict and reviewed revision must remain unchanged.
- Do not read, print, transfer, or place credentials/private keys in command arguments, chat, logs, or scripts. The operator configures model/evidence secrets through the existing protected deployment environment.
- Only Management may be recreated. `url-evidence` may be added without a host port. Preserve every other container ID, all volumes, and all existing Compose files.
- Each production `up`, `stop`, or rollback step requires the owner's explicit approval at execution time. This plan itself changes nothing.

---

### Task 1: Deny-by-Default Endpoint Allowlist

**Files:**
- Create: `management/server/url_candidate_scope.test.mjs`
- Modify: `management/server/url_candidates.mjs`
- Modify: `management/server/index.mjs`
- Modify: `management/server/url_candidate_routes.test.mjs`
- Modify: `management/server/url_classification_pipeline.test.mjs`

**Interfaces:**
- Produces `urlClassificationEndpointAllowed(endpointID: string, env?: object): boolean`.
- Produces `urlClassificationEndpointAllowlistSize(env?: object): number` for non-sensitive health metadata.
- Consumes the existing SIC `authentication.endpoint_id` before `recordUnknownCandidate(...)`.

- [ ] **Step 1: Write failing allowlist tests**

Create `management/server/url_candidate_scope.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { urlClassificationEndpointAllowed, urlClassificationEndpointAllowlistSize } from './url_candidates.mjs'

test('empty, wildcard, and non-matching scopes deny collection', () => {
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', {}), false)
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: '' }), false)
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: '*' }), false)
  assert.equal(urlClassificationEndpointAllowed('OTHERPC', { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'NGHKPC1002' }), false)
})

test('one exact endpoint is allowed and excessive configuration fails closed', () => {
  const env = { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: ' NGHKPC1002, NGHKPC1002 ' }
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', env), true)
  assert.equal(urlClassificationEndpointAllowlistSize(env), 1)
  const excessive = { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: Array.from({ length: 33 }, (_, i) => `PC-${i}`).join(',') }
  assert.equal(urlClassificationEndpointAllowed('PC-1', excessive), false)
  assert.equal(urlClassificationEndpointAllowlistSize(excessive), 0)
})
```

- [ ] **Step 2: Run the tests to verify RED**

Run from `management/`:

```bash
node --test server/url_candidate_scope.test.mjs
```

Expected: FAIL because the exports do not exist.

- [ ] **Step 3: Implement exact, bounded scope parsing**

Add to `management/server/url_candidates.mjs`:

```js
function endpointAllowlist(env) {
  const values = String(env.THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS || '')
    .split(',').map((item) => item.trim()).filter(Boolean)
  const unique = [...new Set(values)]
  if (!unique.length || unique.length > 32 || unique.some((id) => !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(id))) return []
  return unique
}

export function urlClassificationEndpointAllowed(endpointID, env = process.env) {
  return endpointAllowlist(env).includes(endpointID)
}

export function urlClassificationEndpointAllowlistSize(env = process.env) {
  return endpointAllowlist(env).length
}
```

Update the import in `management/server/index.mjs`:

```js
import {
  recordUnknownCandidate,
  urlClassificationEndpointAllowed,
  urlClassificationEndpointAllowlistSize,
} from './url_candidates.mjs'
```

Add the allowlist to the existing collection condition:

```js
if (process.env.THEMIS_URL_CLASSIFICATION_ENABLED === '1' && authentication.mode === 'sic'
  && urlClassificationEndpointAllowed(authentication.endpoint_id)
  && verdict.categories.length === 1 && verdict.categories[0] === 'unknown') {
```

Expose only a count in `/api/health`:

```js
collection: {
  enabled: process.env.THEMIS_URL_CLASSIFICATION_ENABLED === '1',
  allowlisted_endpoints: urlClassificationEndpointAllowlistSize(),
},
```

In `management/server/url_candidate_routes.test.mjs`, add this environment value so the existing allowed-endpoint route test remains valid:

```js
THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'WIN11-CANDIDATE',
```

Update its exact health assertion to include the non-sensitive count:

```js
assert.deepEqual(health.url_classification.collection, { enabled: true, allowlisted_endpoints: 1 })
```

In `management/server/url_classification_pipeline.test.mjs`, add the existing synthetic endpoint to its child-process environment:

```js
THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'WIN11-AI-SYNTHETIC',
```

- [ ] **Step 4: Run focused and regression tests to verify GREEN**

Run from `management/`:

```bash
node --test server/url_candidate_scope.test.mjs server/url_candidates.test.mjs server/url_candidate_routes.test.mjs server/url_verdict_routes.test.mjs server/url_classification_pipeline.test.mjs
npm run lint
npm run build
```

Expected: all tests pass, lint exits 0, and the Vite build exits 0.

- [ ] **Step 5: Commit the prerequisite separately**

```bash
git add management/server/url_candidate_scope.test.mjs management/server/url_candidates.mjs management/server/index.mjs management/server/url_candidate_routes.test.mjs management/server/url_classification_pipeline.test.mjs
git commit -m "feat: add deny-by-default AI URL canary scope"
```

Obtain separate owner approval before pushing, merging, and deploying this prerequisite. Record the deployed commit before continuing.

### Task 2: Canary Configuration and Protected Secrets

**Files:**
- Create locally, never commit: `deploy/compose.ai-url.canary.yaml`
- Reuse: `deploy/compose.url-classification.yaml`
- Reuse all active production Compose files from the deployed Management container metadata.

**Interfaces:**
- Consumes operator-configured `THEMIS_URL_EVIDENCE_TOKEN`, `THEMIS_URL_CLASSIFICATION_MODEL_URL`, `THEMIS_URL_CLASSIFICATION_MODEL_TOKEN`, and `THEMIS_URL_CLASSIFICATION_MODEL`.
- Produces one Compose override with gates defaulting to `"0"` and scope fixed to `NGHKPC1002`.

- [ ] **Step 1: Create the non-secret canary override**

Create `/home/tsupport/Themis/deploy/compose.ai-url.canary.yaml` through the approved deployment-file transfer process:

```yaml
services:
  management:
    environment:
      THEMIS_URL_CLASSIFICATION_ENABLED: "${THEMIS_URL_CLASSIFICATION_ENABLED:-0}"
      THEMIS_URL_CLASSIFICATION_FETCH_ENABLED: "${THEMIS_URL_CLASSIFICATION_FETCH_ENABLED:-0}"
      THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: "NGHKPC1002"
      THEMIS_URL_CLASSIFICATION_WORKERS: "2"
      THEMIS_URL_CLASSIFICATION_MAX_PENDING: "1000"
      THEMIS_URL_EVIDENCE_URL: "https://url-evidence:8791"
      THEMIS_URL_EVIDENCE_TOKEN: "${THEMIS_URL_EVIDENCE_TOKEN:?operator must configure an independent evidence token}"
      THEMIS_URL_CLASSIFICATION_MODEL_URL: "${THEMIS_URL_CLASSIFICATION_MODEL_URL:?operator must configure the HTTPS model endpoint}"
      THEMIS_URL_CLASSIFICATION_MODEL_TOKEN: "${THEMIS_URL_CLASSIFICATION_MODEL_TOKEN:?operator must configure the model token}"
      THEMIS_URL_CLASSIFICATION_MODEL: "${THEMIS_URL_CLASSIFICATION_MODEL:?operator must configure the model identifier}"
```

The operator sets the four referenced secrets/model values in the protected deployment environment. Do not print the resulting Compose configuration.

- [ ] **Step 2: Define the audited Compose wrapper**

From `/home/tsupport/Themis/deploy`, define this function in the shell used for every canary command:

```bash
compose_canary() {
  docker compose --profile supabase --profile semantic --profile ai-url \
    -f compose.yaml -f semantic.compose.yaml -f supabase.compose.yaml \
    -f compose.local.yaml -f compose.internal-sic.yaml \
    -f compose.url-verdict.local.yaml -f compose.url-classification.yaml \
    -f compose.ai-url.canary.yaml "$@"
}
```

- [ ] **Step 3: Validate configuration without revealing environment values**

```bash
compose_canary config --quiet
```

Expected: exit 0 and no output. A missing secret/model value is a stop condition; the operator must correct it outside the agent session.

- [ ] **Step 4: Preflight TLS readability and model transport**

```bash
docker run --rm --user 100:101 \
  -v /home/tsupport/Themis/deploy/tls:/tls:ro \
  alpine:3.22 test -r /tls/url-verdict.key
```

Expected: exit 0. If it fails, stop and request an operator-owned privileged ACL change granting container UID `100` read access. Do not make the key world-readable or run the evidence service as root.

Verify the certificate identity without printing key material:

```bash
openssl x509 -in /home/tsupport/Themis/deploy/tls/url-verdict.crt -noout -checkhost url-evidence
```

Expected: output confirms that `url-evidence` matches. A mismatch stops the canary; the operator must issue/mount a CA-trusted certificate with a `url-evidence` SAN through a separate certificate-change approval. Do not disable TLS verification.

The configured model URL must be HTTPS. Management code rejects non-loopback HTTP model endpoints, so an HTTP-only vLLM endpoint is a stop condition requiring a separately approved TLS change. The owner must also confirm that the configured URL belongs to the intended vLLM service and that the configured model identifier is served there; do not switch semantic-analysis services as a side effect.

### Task 3: Build and Synthetic Dependency Preflight With Gates Disabled

**Files:**
- Create locally: `/home/tsupport/themis-ai-url-canary-baseline.json`
- Create locally: `/home/tsupport/themis-ai-url-canary-before-containers.tsv`
- No repository source changes.

- [ ] **Step 1: Capture non-sensitive baseline state**

```bash
docker ps --format '{{.Names}}\t{{.ID}}\t{{.Image}}' > /home/tsupport/themis-ai-url-canary-before-containers.tsv
pre_canary_image=$(docker inspect themis-management-1 --format '{{.Image}}')
docker image inspect themis-management:pre-ai-url-canary >/dev/null 2>&1 && { echo 'pre-canary rollback tag already exists'; exit 1; }
docker tag "$pre_canary_image" themis-management:pre-ai-url-canary
docker exec themis-management-1 node --input-type=module -e '
const headers = { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}` };
const get = async (path) => { const response = await fetch(`http://127.0.0.1:8787${path}`, { headers }); if (!response.ok) throw new Error(`${path}: ${response.status}`); return response.json(); };
const reviewed = await get("/api/reviewed-url-classifications");
const candidates = await get("/api/url-classification/candidates");
const jobs = await get("/api/url-classification/jobs");
if (candidates.entries.length || jobs.entries.length || jobs.suggestions.length) throw new Error("pre-existing AI URL work must be reviewed before a synthetic canary");
console.log(JSON.stringify({ reviewed_revision: reviewed.revision, reviewed_entry_count: reviewed.entries.length, candidate_count: candidates.entries.length, ai_job_count: jobs.entries.length, suggestion_count: jobs.suggestions.length }));
' | tee /home/tsupport/themis-ai-url-canary-baseline.json
```

Expected: valid JSON containing only revision/count metadata, with all three AI work counts at zero.

- [ ] **Step 2: Verify the benign fixture is provider-unknown before enabling anything**

```bash
docker exec themis-management-1 node --input-type=module -e '
const headers = { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}`, "Content-Type": "application/json" };
const response = await fetch("http://127.0.0.1:8787/api/url-verdict/lookup", { method: "POST", headers, body: JSON.stringify({ url: "https://example.com/" }) });
const body = await response.json();
if (!response.ok || JSON.stringify(body.categories) !== "[\"unknown\"]") throw new Error("example.com is not a verified-unknown canary fixture");
console.log(JSON.stringify({ status: response.status, categories: body.categories }));
'
```

Expected: `{"status":200,"categories":["unknown"]}`. Any other result stops the canary.

- [ ] **Step 3: Build images and apply disabled-gate configuration**

After explicit owner approval:

```bash
compose_canary build management url-evidence
compose_canary up -d --no-deps --no-build management
compose_canary up -d --no-deps --no-build url-evidence
```

Expected: Management remains healthy; `url-evidence` becomes healthy; no host port is published. No candidate/job should exist solely because configuration was applied.

- [ ] **Step 4: Verify evidence health without exposing credentials**

```bash
docker exec themis-management-1 node --input-type=module -e '
import { urlEvidenceHealth } from "./server/url_evidence_client.mjs";
console.log(await urlEvidenceHealth());
'
docker inspect themis-url-evidence-1 --format '{{json .HostConfig.PortBindings}}'
```

Expected: `{ enabled: true, status: "ready" }` followed by `null` or `{}`.

- [ ] **Step 5: Call the configured model with synthetic evidence only**

```bash
docker exec themis-management-1 node --input-type=module -e '
import { createHash } from "node:crypto";
import { classifyURLEvidence } from "./server/url_classification_gateway.mjs";
const text = "Synthetic business software documentation for a controlled canary.";
const result = await classifyURLEvidence({
  host: "public.example", final_url: "https://public.example/", fetch_status: "success",
  title: "Synthetic canary", language: "en", text, truncated: false,
  evidence_content_sha256: createHash("sha256").update(text).digest("hex"), extraction_version: "static-html-v1",
});
console.log(JSON.stringify({ decision: result.decision, categories: result.categories, model_version: result.model_version, skill_version: result.skill_version }));
'
```

Expected: exit 0 with `suggest` or `abstain`. Do not print prompts, response envelopes, or evidence text. A timeout, schema error, certificate error, or HTTP configuration error stops before collection.

### Task 4: Collection-Only Single-Endpoint Canary

- [ ] **Step 1: Enable collection only**

The operator sets `THEMIS_URL_CLASSIFICATION_ENABLED=1` and leaves `THEMIS_URL_CLASSIFICATION_FETCH_ENABLED=0` in the protected deployment environment. After explicit owner approval:

```bash
compose_canary up -d --no-deps --no-build management
docker exec themis-management-1 sh -c 'printf "collection=%s worker=%s scope=%s\n" "$THEMIS_URL_CLASSIFICATION_ENABLED" "$THEMIS_URL_CLASSIFICATION_FETCH_ENABLED" "$THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS"'
```

Expected: `collection=1 worker=0 scope=NGHKPC1002`.

Capture the total candidate count before navigation:

```bash
docker exec themis-management-1 node --input-type=module -e '
const response = await fetch("http://127.0.0.1:8787/api/url-classification/candidates", { headers: { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}` } });
if (!response.ok) throw new Error(`candidate baseline: ${response.status}`);
const body = await response.json();
console.log(JSON.stringify({ candidate_count: body.entries.length }));
' > /home/tsupport/themis-ai-url-canary-candidate-baseline.json
```

- [ ] **Step 2: Generate one benign endpoint observation**

On `NGHKPC1002`, open `https://example.com/` once in the Themis-managed browser. Do not use an admin lookup for this step because administrative lookups are intentionally excluded from candidate collection.

Expected: navigation receives the same immediate provider verdict; no block-page change is expected.

- [ ] **Step 3: Verify one host-only candidate and no AI job**

```bash
docker exec themis-management-1 node --input-type=module -e '
const headers = { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}` };
const get = async (path) => { const response = await fetch(`http://127.0.0.1:8787${path}`, { headers }); if (!response.ok) throw new Error(`${path}: ${response.status}`); return response.json(); };
const candidates = await get("/api/url-classification/candidates");
const jobs = await get("/api/url-classification/jobs");
const fixture = candidates.entries.filter((entry) => entry.host === "example.com");
if (fixture.length !== 1 || fixture[0].state !== "pending" || jobs.entries.length !== 0) throw new Error("collection-only canary did not converge");
if (JSON.stringify(candidates).includes("NGHKPC1002")) throw new Error("endpoint identity leaked into the candidate API");
console.log(JSON.stringify({ host: fixture[0].host, state: fixture[0].state, endpoint_count: fixture[0].endpoint_count, ai_jobs: jobs.entries.length }));
'
```

Expected: one `example.com` candidate, `pending`, one endpoint count, and zero jobs. Do not print unrelated candidate hosts.

- [ ] **Step 4: Verify no other endpoint created candidates**

```bash
before=$(python3 -c 'import json; print(json.load(open("/home/tsupport/themis-ai-url-canary-candidate-baseline.json"))["candidate_count"])')
after=$(docker exec themis-management-1 node --input-type=module -e '
const response = await fetch("http://127.0.0.1:8787/api/url-classification/candidates", { headers: { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}` } });
if (!response.ok) throw new Error(`candidate count: ${response.status}`);
const body = await response.json();
console.log(body.entries.length);
')
test "$after" -eq "$((before + 1))"
```

Expected: exactly one new total candidate, which is the `example.com` fixture asserted above. Any additional candidate is a stop condition: disable both gates and preserve state for diagnosis. Do not delete candidate/association records during diagnosis.

### Task 5: Worker Execution and Human Rejection/Abstention

- [ ] **Step 1: Enable the worker**

The operator sets `THEMIS_URL_CLASSIFICATION_FETCH_ENABLED=1` while collection remains `1`. After explicit owner approval:

```bash
compose_canary up -d --no-deps --no-build management
```

Expected: Management healthy, collection `1`, worker `1`, evidence `ready`, workers `2`.

- [ ] **Step 2: Re-trigger the persisted candidate through a fresh signed lookup**

The current broker recovers persisted jobs on restart but does not automatically enqueue candidates recorded while the worker was disabled. A second verified-`unknown` lookup is therefore mandatory, but repeating the same browser navigation is not sufficient by itself.

The endpoint's persistent URL-verdict cache is host-scoped when the provider reports `VerdictScope() == "host"`: scheme and host remain in the key, while path, query, and fragment are removed. Reopening `https://example.com/`, adding a query string, or restarting Management can therefore reuse the cached verdict without contacting Management.

Before enabling the worker, record the original endpoint verdict's `expires_at`. After enabling the worker, wait until that signed endpoint verdict has expired if it is still cached, then open `https://example.com/` once on `NGHKPC1002`. Do not delete endpoint cache state or restart the endpoint to force a lookup. If the original expiry is unavailable, stop and select a fresh, separately approved provider-unknown fixture instead of repeatedly navigating.

Immediately verify that the fixture's `occurrence_count` advances by exactly one and that exactly one job exists before starting the job monitor. An unchanged count means no signed lookup reached Management; it is not evidence of a model failure and must not trigger blind repeated navigation.

- [ ] **Step 3: Observe bounded job states**

The monitor is read-only and allows up to 15 minutes so it covers the configured 180-second inference timeout and bounded retry backoff. It must never trigger a retry or a second fixture job.

```bash
docker exec themis-management-1 node --input-type=module -e '
const headers = { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}` };
let terminal;
for (let attempt = 0; attempt < 180; attempt += 1) {
  const response = await fetch("http://127.0.0.1:8787/api/url-classification/jobs", { headers });
  if (!response.ok) throw new Error(`jobs: ${response.status}`);
  const body = await response.json();
  const job = body.entries.find((entry) => entry.host === "example.com");
  if (job && ["suggested", "abstained", "failed"].includes(job.state)) { terminal = job; break; }
  await new Promise((resolve) => setTimeout(resolve, 5000));
}
if (!terminal || terminal.state === "failed" || terminal.attempts > 3) throw new Error(`canary job failed or did not converge: ${terminal?.error_class || "timeout"}`);
console.log(JSON.stringify({ state: terminal.state, fetch_state: terminal.fetch_state, model_state: terminal.model_state, attempts: terminal.attempts, error_class: terminal.error_class }));
'
```

Expected terminal state: `suggested` or `abstained`, with no more than three attempts. `failed` is a stop condition; do not retry repeatedly. Preserve the error class and execute the gate rollback.

- [ ] **Step 4: Enforce human review without publication**

If the result is `suggested`, the human reviewer opens **Policy → AI URL Review**, verifies the synthetic fixture, enters rationale `Synthetic canary: no operational publication`, and then selects **Reject without publication**. Verify the recorded reviewer, non-empty rationale, `rejected` status, and `not_published` publication state through the read-only invariant check below. An empty rationale is a procedural deviation: preserve the review, do not rewrite it or approve the category, record the deviation, and complete the safety rollback.

If the result is `abstained`, leave it unapproved. The UI must not offer an approval path for abstention.

Do not approve any category in this synthetic production canary.

- [ ] **Step 5: Verify operational invariants**

```bash
docker exec themis-management-1 node --input-type=module -e '
const headers = { Authorization: `Bearer ${process.env.THEMIS_MANAGEMENT_TOKEN}`, "Content-Type": "application/json" };
const request = async (path, options) => { const response = await fetch(`http://127.0.0.1:8787${path}`, { ...options, headers }); if (!response.ok) throw new Error(`${path}: ${response.status}`); return response.json(); };
const reviewed = await request("/api/reviewed-url-classifications");
const verdict = await request("/api/url-verdict/lookup", { method: "POST", body: JSON.stringify({ url: "https://example.com/" }) });
const candidates = await request("/api/url-classification/candidates");
const jobs = await request("/api/url-classification/jobs");
const candidate = candidates.entries.find((entry) => entry.host === "example.com");
const fixtureJobs = jobs.entries.filter((entry) => entry.host === "example.com");
const fixtureSuggestions = jobs.suggestions.filter((entry) => entry.host === "example.com");
if (JSON.stringify(verdict.categories) !== "[\"unknown\"]") throw new Error("synthetic canary changed the operational verdict");
if (reviewed.entries.some((entry) => entry.host === "example.com" && entry.source === "approved_ai")) throw new Error("AI publication occurred");
if (candidates.entries.length !== 1 || !candidate || fixtureJobs.length !== 1 || !["abstained", "rejected"].includes(fixtureJobs[0].state)) throw new Error("unexpected canary candidate or job state");
if (fixtureSuggestions.some((entry) => entry.status === "approved" || entry.publication_status === "published")) throw new Error("AI suggestion publication occurred");
if (fixtureJobs[0].state === "rejected") {
  if (candidate.state !== "rejected" || fixtureSuggestions.length !== 1) throw new Error("rejected job does not have exactly one rejected fixture suggestion");
  const suggestion = fixtureSuggestions[0];
  if (suggestion.status !== "rejected" || suggestion.publication_status !== "not_published" || suggestion.reviewer !== "management-admin") throw new Error("human rejection was not recorded without publication");
  if (suggestion.rationale !== "Synthetic canary: no operational publication") throw new Error("required synthetic-canary review rationale is missing or different");
}
if (JSON.stringify(fixtureJobs).match(/raw_text|extracted_text|system_prompt|model_response_body/)) throw new Error("raw evidence or prompts persisted");
console.log(JSON.stringify({ categories: verdict.categories, reviewed_revision: reviewed.revision, fixture_job_states: fixtureJobs.map((job) => job.state), suggestion_states: fixtureSuggestions.map((suggestion) => suggestion.status), publication_states: fixtureSuggestions.map((suggestion) => suggestion.publication_status), review_rationale_present: fixtureSuggestions.map((suggestion) => Boolean(suggestion.rationale)) }));
'
```

Compare `reviewed_revision` with `/home/tsupport/themis-ai-url-canary-baseline.json`. They must match exactly.

- [ ] **Step 6: Verify service isolation and privacy**

Expected checks:

```bash
docker ps --filter label=com.docker.compose.project=themis --filter health=unhealthy --format '{{.Names}}'
docker inspect themis-url-evidence-1 --format '{{json .HostConfig.PortBindings}}'
```

Expected: no unhealthy service names and no published evidence ports. Compare container IDs with the baseline: every non-Management container must be unchanged except the intentional `themis-url-evidence-1` addition. No logs or stored jobs may contain webpage text, prompts, cookies, authorization headers, endpoint associations, or model response envelopes.

### Task 6: Rollback and Acceptance Record

- [ ] **Step 1: Execute normal gate rollback**

The operator returns both protected environment values to `0`. After explicit owner approval:

```bash
compose_canary up -d --no-deps --no-build management
```

Expected: collection `0`, worker `0`, evidence health `disabled` in Management, and no new candidates/jobs.

- [ ] **Step 2: Stop the optional evidence container after approval**

```bash
compose_canary stop url-evidence
```

Expected: only `themis-url-evidence-1` stops. Preserve its image, configuration, and logs for audit. Do not remove volumes or production data.

- [ ] **Step 3: Use full image rollback only for an existing-behavior regression**

If Management behavior regresses, obtain separate owner approval before replacing the current tag with the preserved pre-AI image and recreating Management:

```bash
docker tag themis-management:pre-ai-url-canary themis-management:latest
compose_canary up -d --no-deps --no-build management
```

This is not part of normal canary completion and must never run automatically.

- [ ] **Step 4: Record the acceptance result**

For an abstained result, record:

```json
{
  "endpoint_scope_count": 1,
  "fixture_host": "example.com",
  "candidate_created": true,
  "job_terminal_state": "abstained",
  "human_action": "none",
  "ai_publications": 0,
  "reviewed_revision_changed": false,
  "operational_verdict_changed": false,
  "non_management_containers_changed": false,
  "rollback_completed": true
}
```

For a suggested result, use the same record with `"job_terminal_state": "suggested"`, `"human_action": "rejected"`, and `"review_rationale_present": true`.

A blank rationale is a procedural deviation even when rejection, non-publication, and rollback are safe. Do not rewrite an existing review to make the acceptance record pass; preserve the record and require a fresh, separately approved canary for full procedural acceptance.

The canary passes only when every value matches its stated expectation and both gates finish at `0`. A failed canary remains disabled and retains its bounded state for diagnosis; it never relaxes the allowlist, enables automatic publication, or deletes evidence to force a pass.
