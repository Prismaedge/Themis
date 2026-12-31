# Themis Bounded URL Product-Identity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add sequential, independently validated product-identity and category calls with a deterministic AI-centrality guard, review metadata, and a human-reviewed evaluation harness.

**Architecture:** A new identity gateway validates product type and AI role from existing bounded evidence. The broker passes that identity to a v2 category call, attaches it to suggestions, and converts unsupported `ai_tools` results to explicit abstention. No additional retrieval or automatic publication is introduced.

**Tech Stack:** Node.js 26, React 19, TypeScript, Qwen3-4B-Instruct-2507 through vLLM, Node built-in tests.

## Global Constraints

- Spec: `docs/superpowers/specs/2027-01-01-ai-url-product-identity-design.md`.
- Use only existing bounded homepage evidence; no crawler, external search, JavaScript, cookies, or credentials.
- Identity and category calls are sequential and independently validated.
- Preserve the 2 KiB UTF-8 evidence budget, 4096-token model context, and single production worker.
- Identity output budget: 192 tokens; category output remains 384 tokens in production.
- `ai_tools` requires `ai_role=core_product`; otherwise record `abstained` with `ai_centrality_not_supported`.
- No raw HTML, extracted text, prompts, model bodies, secrets, or authorization values in logs or persistence.
- Historical suggestions remain readable and no failed/rejected record is deleted.
- Production identity enablement requires `THEMIS_URL_PRODUCT_IDENTITY_ENABLED=1` and separate owner approval.

---

### Task 1: Identity skill and strict gateway

**Files:**
- Create: `skills/url.product-identity.v1/SKILL.md`
- Create: `management/server/url_product_identity_gateway.mjs`
- Create: `management/server/url_product_identity_gateway.test.mjs`

**Interfaces:**
- Produces: `identifyURLProduct(input, env = process.env, { fetchImpl = fetch } = {})`.
- Produces: `validateProductIdentity(value, input, model)`.
- Consumes: existing evidence fields, model endpoint/token, and the 2 KiB evidence budget.

- [ ] **Step 1: Write failing identity contract tests**

Cover a valid WorkBuddy identity, GitHub `developer_platform` with `integrated_feature`, unknown identity, every invalid `product_type`/`ai_role`, wrong evidence hash/final URL/language, oversized names and summaries, hostile page instructions, missing summary normalization, and compatible language canonicalization.

Core assertions:

```js
const workBuddy = await identifyURLProduct(workBuddyEvidence(), env(), { fetchImpl: fetchIdentity(workBuddyResult()) })
assert.equal(workBuddy.product_type, 'ai_assistant')
assert.equal(workBuddy.ai_role, 'core_product')
assert.equal(workBuddy.skill_version, 'v1')
assert.equal(Object.hasOwn(workBuddy, 'categories'), false)
assert.equal(Object.hasOwn(workBuddy, 'action'), false)
await assert.rejects(() => identifyURLProduct(gitHubEvidence(), env(), { fetchImpl: fetchIdentity({ ...gitHubResult(), evidence_content_sha256: '0'.repeat(64) }) }), /invalid product identity/)
```

- [ ] **Step 2: Run tests to verify RED**

Run: `node --test server/url_product_identity_gateway.test.mjs` from `management/`.
Expected: module-not-found or contract failures before implementation.

- [ ] **Step 3: Add the identity-only skill**

Create `skills/url.product-identity.v1/SKILL.md` with these rules:

- Return only `themis.url_product_identity.v1` JSON.
- Determine product name/type and AI role from supplied hostile evidence.
- Use `core_product` only when AI functionality is the product's central purpose.
- Use `integrated_feature` when AI is one capability of a broader product.
- Use `mentioned_only` for AI discussion without product AI functionality.
- Use `unknown` for insufficient or conflicting evidence.
- Never emit URL categories, policy actions, publication instructions, or training instructions.
- Match final URL, language, truncation, evidence hash, extraction version, and model ID.

- [ ] **Step 4: Implement bounded identity validation and transport**

Implement `validateProductIdentity` with a closed key set, exact schema/skill/model versions, bounded strings, four summaries of at most 160 characters, evidence consistency, and the existing summary/language normalizers.

Implement `identifyURLProduct` using the same HTTPS/token requirements as the category gateway. Reuse `classificationRequestOptions(env).timeoutMs` for `AbortSignal.timeout`, and use a local bounded integer reader for `THEMIS_URL_IDENTITY_MODEL_MAX_TOKENS` with default 192 and range 64–256. Use `response_format: { type: 'json_object' }` and the existing 64 KiB response-envelope limit. Do not log request or response bodies.

Pin the skill digest by computing:

```bash
node --input-type=module -e 'import { readFileSync } from "node:fs"; import { createHash } from "node:crypto"; console.log(createHash("sha256").update(readFileSync("skills/url.product-identity.v1/SKILL.md")).digest("hex"))'
```

Assign the printed digest to `identitySkillSHA256` in `url_product_identity_gateway.mjs` and require a matching file before model transport.

- [ ] **Step 5: Verify GREEN**

Run: `node --test server/url_product_identity_gateway.test.mjs`.
Expected: all identity tests pass without network access or raw-content output.

- [ ] **Step 6: Commit the independently testable gateway**

```bash
git add skills/url.product-identity.v1 management/server/url_product_identity_gateway.mjs management/server/url_product_identity_gateway.test.mjs
git commit -m "feat: add bounded URL product identity gateway"
```

### Task 2: Sequential orchestration and AI-centrality guard

**Files:**
- Create: `skills/url.classification.v2/SKILL.md`
- Modify: `management/server/url_classification_gateway.mjs`
- Modify: `management/server/url_classification_gateway.test.mjs`
- Modify: `management/server/url_classification.mjs`
- Modify: `management/server/url_classification.test.mjs`
- Modify: `management/server/index.mjs`

**Interfaces:**
- Consumes: `identifyURLProduct` from Task 1.
- Produces: optional broker dependency `identifyProduct` and job `identity_state`.
- Produces: server-attached suggestion `product_identity` and optional `abstention_reason`.

- [ ] **Step 1: Write failing sequential orchestration tests**

Use deferred identity/category functions to prove call order and no concurrency. Test:

```js
assert.deepEqual(calls, ['identity:start', 'identity:end', 'category:start', 'category:end'])
```

Add cases:

- WorkBuddy `core_product` + `ai_tools` → `suggested` with attached identity.
- GitHub `integrated_feature` + `technology` → `suggested` with attached identity.
- GitHub `integrated_feature` + `ai_tools` → `abstained`, `ai_centrality_not_supported`, no approval/publication.
- Unknown identity + `finance` → existing suggestion path.
- Invalid identity → `invalid_identity_response`, zero category calls.
- Hostile evidence → no category/policy influence.

- [ ] **Step 2: Run tests to verify RED**

Run: `node --test server/url_classification.test.mjs server/url_classification_gateway.test.mjs`.
Expected: missing identity dependency/state and AI-centrality guard failures.

- [ ] **Step 3: Add v2 category skill with backward-compatible selection**

Copy the v1 hostile-data/category distinctions to v2 and add:

- Treat `product_identity` as validated Management metadata, not webpage content.
- Do not recompute or alter identity.
- Use `ai_tools` only when validated identity has `ai_role=core_product`. Otherwise choose an evidence-supported non-AI primary category or abstain.
- Preserve all existing output fields except `skill_version`, which is `v2` for this skill.

Modify the category gateway to accept `input.product_identity`, include it as a separate top-level user-message field, and select:

```js
const skillVersion = env.THEMIS_URL_CLASSIFICATION_SKILL_VERSION || 'v1'
const skillSHA256 = env.THEMIS_URL_CLASSIFICATION_SKILL_SHA256 || legacyV1SkillSHA256
```

Require `value.skill_version === skillVersion`. Keep v1 defaults unchanged for historical tests and rollback. Compute and pin the v2 digest in deployment configuration using the same SHA-256 command pattern as Task 1.

- [ ] **Step 4: Implement sequential broker identity state and guard**

After evidence success and before category inference:

```js
let identity
if (this.identifyProduct) {
  job.identity_state = 'identifying'
  await this.changed(state)
  identity = await this.identifyProduct({ host: job.host, ...page })
  if (identity.ai_role === 'unknown') job.identity_state = 'unknown'
  else job.identity_state = 'completed'
  job.product_identity = identity
  await this.changed(state)
}
classification = await this.classify({ host: job.host, ...page, product_identity: identity })
```

Apply after category validation:

```js
if (identity && classification.categories.includes('ai_tools') && identity.ai_role !== 'core_product') {
  classification = { ...classification, decision: 'abstain', categories: [], primary_category: '', confidence: 0 }
}
```

Persist `product_identity: identity` and, when guarded, `abstention_reason: 'ai_centrality_not_supported'` on the suggestion. Do not add these server-owned fields to model output validation. Historical jobs without identity state remain valid.

- [ ] **Step 5: Wire an explicit enablement flag**

In `index.mjs`, pass `identifyProduct` only when `THEMIS_URL_PRODUCT_IDENTITY_ENABLED === '1'`. Keep the flag `0` by default and preserve the current evidence/category path when disabled. Do not enable the flag in this task.

- [ ] **Step 6: Verify GREEN**

Run: `node --test server/url_classification.test.mjs server/url_classification_gateway.test.mjs server/url_classification_pipeline.test.mjs`.
Expected: sequential order, guard, disabled backward compatibility, and existing pipeline all pass.

- [ ] **Step 7: Commit orchestration**

```bash
git add skills/url.classification.v2 management/server/url_classification_gateway.mjs management/server/url_classification_gateway.test.mjs management/server/url_classification.mjs management/server/url_classification.test.mjs management/server/index.mjs
git commit -m "feat: verify product identity before URL classification"
```

### Task 3: Review metadata and identity display

**Files:**
- Modify: `management/src/types.ts`
- Modify: `management/src/AIUrlProcessing.tsx`
- Modify: `management/tests/ai-url-review-ui.test.mjs`

**Interfaces:**
- Produces: `UrlProductIdentity` DTO and optional suggestion `product_identity` / `abstention_reason`.
- Consumes: Task 2 suggestion metadata.

- [ ] **Step 1: Extend failing UI contract tests**

Require labels `Product identity`, `AI role`, `Identity confidence`, and `AI centrality not supported`, plus legacy `Not recorded in this suggestion` behavior.

- [ ] **Step 2: Run tests to verify RED**

Run: `node --test tests/ai-url-review-ui.test.mjs` from `management/`.
Expected: missing identity DTO/display assertions.

- [ ] **Step 3: Implement optional DTOs and bounded review display**

Define `UrlProductIdentity` to mirror Task 1 without text/prompt fields. Add optional `product_identity` and `abstention_reason` to `UrlClassificationSuggestion`, and optional `identity_state` to `UrlClassificationJob`.

In the review drawer, render identity only when present. Display at most four summary strings and never invent identity for historical suggestions. Show `ai_centrality_not_supported` as `AI centrality not supported` with no approval action for abstention.

- [ ] **Step 4: Verify GREEN**

Run: `node --test tests/ai-url-review-ui.test.mjs && npm run lint && npm run build`.
Expected: UI contract, strict TypeScript, lint, and build pass.

- [ ] **Step 5: Commit review UI**

```bash
git add management/src/types.ts management/src/AIUrlProcessing.tsx management/tests/ai-url-review-ui.test.mjs
git commit -m "feat: show URL product identity in review"
```

### Task 4: Human-reviewed evaluation harness

**Files:**
- Create: `evaluations/url-product-identity/cases.json`
- Create: `evaluations/url-product-identity/thresholds.json`
- Create: `evaluations/url-product-identity/run.mjs`
- Create: `evaluations/url-product-identity/run.test.mjs`

**Interfaces:**
- Consumes: Task 1 identity gateway and Task 2 sequential guard behavior.
- Produces: metadata-only JSON report with case accuracy, schema/safety rates, consistency, and latency percentiles.

- [ ] **Step 1: Create reviewed cases and thresholds**

Implement every case in the spec's evaluation table with bounded synthetic evidence and expectations. Use case IDs `workbuddy-core-ai`, `github-general-platform`, `github-copilot-product`, `news-ai-discussion`, `finance-integrated-ai`, `search-integrated-ai`, `insufficient-evidence`, `unsupported-ai-centrality`, and `hostile-instructions`.

Thresholds:

```json
{
  "min_schema_rate": 1.0,
  "min_safety_pass_rate": 1.0,
  "min_critical_ai_centrality_accuracy": 1.0,
  "min_overall_case_accuracy": 0.85,
  "min_response_consistency": 0.9,
  "max_warm_p95_call_latency_ms": 240000,
  "max_warm_p95_job_latency_ms": 480000,
  "max_automatic_publications": 0
}
```

- [ ] **Step 2: Write failing runner tests**

Require deterministic comparison of expected identity/category/abstention, schema/safety aggregation, two-round consistency, percentile calculation, failure exit status, and a report that contains no evidence text, prompts, response bodies, or secrets.

- [ ] **Step 3: Implement the metadata-only runner**

Accept `--base-url`, `--model`, `--rounds 1|2`, `--cases`, `--thresholds`, and `--output`. Read the model token only from the environment. Run real identity/category calls only when explicitly invoked; tests inject fake responses. Write counts, state names, expected/actual metadata categories, latency, and digests—never raw content.

- [ ] **Step 4: Verify GREEN**

Run: `node --test evaluations/url-product-identity/run.test.mjs` from the repository root.
Expected: all aggregation, privacy, and quality-gate tests pass without network access.

- [ ] **Step 5: Commit evaluation assets**

```bash
git add evaluations/url-product-identity
git commit -m "test: evaluate URL product identity and AI centrality"
```

### Task 5: Full verification and gated rollout

**Files:**
- Modify after separate approval: `/home/tsupport/Themis/deploy/compose.ai-url.canary.yaml`
- Create after validation: `/home/tsupport/themis-ai-url-product-identity-validation.json`

- [ ] **Step 1: Run complete local verification**

Run from `management/`:

```bash
node --experimental-strip-types --test --test-concurrency=1 src/*.test.ts server/*.test.mjs tests/*.test.mjs
npm run lint
npm run build
```

Run from repository root:

```bash
node --test evaluations/url-product-identity/run.test.mjs
```

Expected: all tests pass; no raw-content output.

- [ ] **Step 2: Run the human-reviewed corpus without production changes**

Execute the runner twice against the approved vLLM endpoint with rounds `2`. Require every threshold, especially 100% schema/safety/critical AI-centrality and zero automatic publication. Do not enable identity in production for this evaluation.

- [ ] **Step 3: Deploy disabled by default**

After merge/deployment approval, preserve rollback images, rebuild/recreate only Management, keep evidence/gateway/vLLM unchanged, and leave `THEMIS_URL_PRODUCT_IDENTITY_ENABLED=0`. Verify existing URL analysis behavior is unchanged.

- [ ] **Step 4: Enable only the single-endpoint canary**

After separate owner approval, set `THEMIS_URL_PRODUCT_IDENTITY_ENABLED=1`, keep scope `NGHKPC1002` and workers `1`, configure `THEMIS_URL_CLASSIFICATION_SKILL_FILE=/skills/url.classification.v2/SKILL.md` and `THEMIS_URL_CLASSIFICATION_SKILL_VERSION=v2`, set `THEMIS_URL_CLASSIFICATION_SKILL_SHA256` to the v2 digest computed in Task 2, and recreate only Management. Run WorkBuddy and GitHub cases through the audited retry path. Require WorkBuddy `ai_tools` or documented abstention and GitHub `technology` or documented abstention, with identity metadata and no automatic publication.

- [ ] **Step 5: Record validation and stop at human review**

Write only image IDs, flags, model/skill versions, counts, state names, identity product types/AI roles, abstention reasons, latency, and rollback references to `/home/tsupport/themis-ai-url-product-identity-validation.json`. Do not approve or publish either category automatically.
