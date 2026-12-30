# AI URL Workspace Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a standalone, accessible four-tab AI URL Review workspace before Settings, with unique component ownership and privacy-safe read-only runtime status.

**Architecture:** Extract the existing processing UI into `AIUrlProcessing`, make `AIUrlReview` a tab shell that mounts each related component once, and move URL-specific controls out of General. Add a pure status builder and authenticated status route; no configuration write API or production enablement.

**Tech Stack:** React 19/TypeScript, Node.js 26, existing Management APIs, Tailwind, Node test runner, Vite.

## Global Constraints

- Base: approved `docs/ai-url-workspace` branch and `main` at `5da884af573a536579862dc3f6ee3489346cf513`.
- No production deployment, AI gate changes, vLLM/evidence network changes, TLS/ACL changes, or secret editing.
- No automatic publication, model configuration write forms, or duplicated General/workspace component instances.
- Status responses never include endpoint URLs, tokens, authorization values, cookies, or private keys.
- Preserve existing provider, reviewed publication, feedback, candidate, and review semantics.
- Use test-first changes and sequential Management integration tests.

---

### Task 1: Standalone Four-Tab Workspace

**Files:**
- Create: `management/src/AIUrlProcessing.tsx`
- Create: `management/tests/ai-url-workspace-ui.test.mjs`
- Modify: `management/src/AIUrlReview.tsx`
- Modify: `management/src/App.tsx`
- Modify: `management/src/Settings.tsx`
- Modify: `management/tests/reviewed-url-console-ui.test.mjs`
- Modify: `management/tests/ai-training-feedback-ui.test.mjs`
- Modify: `management/tests/url-verdict-console-ui.test.mjs`

**Interfaces:**
- `AIUrlProcessing()` retains the current processing/review implementation.
- `AIUrlReview({urlVerdictSettings, onUpdateUrlVerdict})` owns tabs `processing | reviewed | provider | feedback` and mounts each panel once.

- [ ] **Step 1: Write failing workspace ownership tests**

Create `management/tests/ai-url-workspace-ui.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')
const workspace = readFileSync(new URL('../src/AIUrlReview.tsx', import.meta.url), 'utf8')
const processing = readFileSync(new URL('../src/AIUrlProcessing.tsx', import.meta.url), 'utf8')
const settings = readFileSync(new URL('../src/Settings.tsx', import.meta.url), 'utf8')

test('standalone workspace owns four accessible panels exactly once', () => {
  const policy = app.slice(app.indexOf('const policyNavigation'), app.indexOf('const objectNavigation'))
  assert.ok(!policy.includes('ai-url-review'))
  assert.ok(app.indexOf('renderNavItem(extensionNavigation)') < app.indexOf('renderNavItem(aiUrlReviewNavigation)'))
  assert.ok(app.indexOf('renderNavItem(aiUrlReviewNavigation)') < app.indexOf("renderNavGroup('Settings'"))
  for (const label of ['Processing', 'Reviewed labels', 'Provider & feeds', 'AI feedback']) assert.ok(workspace.includes(label), label)
  for (const component of ['AIUrlProcessing', 'ReviewedUrlClassifications', 'UrlVerdictSettings', 'AiTrainingFeedback']) assert.ok(workspace.includes(`<${component}`), component)
  assert.ok(workspace.includes('role="tablist"'))
  assert.ok(workspace.includes('role="tabpanel"'))
  assert.ok(workspace.includes('hidden={active !=='))
  assert.ok(processing.includes('export function AIUrlProcessing()'))
})

test('General no longer mounts URL-specific components', () => {
  for (const component of ['UrlVerdictSettings', 'ReviewedUrlClassifications', 'AiTrainingFeedback']) assert.ok(!settings.includes(`<${component}`))
})
```

Update the existing reviewed/provider/feedback UI tests to read `AIUrlReview.tsx` as their owner instead of `Settings.tsx`.

- [ ] **Step 2: Verify RED**

```bash
node --test management/tests/ai-url-workspace-ui.test.mjs
```

Expected: failure because `AIUrlProcessing.tsx` and the standalone tab shell do not exist.

- [ ] **Step 3: Extract processing and implement the tab shell**

Move the current processing component unchanged into `AIUrlProcessing.tsx` and rename its export:

```ts
export function AIUrlProcessing() {
```

Make `AIUrlReview.tsx` import and mount:

```tsx
const sections = [
  ['processing', 'Processing'],
  ['reviewed', 'Reviewed labels'],
  ['provider', 'Provider & feeds'],
  ['feedback', 'AI feedback'],
] as const
```

Use `role="tablist"`, `role="tab"`, `aria-selected`, `aria-controls`, roving `tabIndex`, Left/Right/Home/End handling, and four `tabpanel` elements with `hidden={active !== 'id'}`. Mount only these component instances:

```tsx
<AIUrlProcessing/>
<ReviewedUrlClassifications/>
<UrlVerdictSettings settings={urlVerdictSettings} onUpdate={onUpdateUrlVerdict}/>
<AiTrainingFeedback/>
```

Keep all four mounted and hide inactive panels so local drafts survive tab switches.

- [ ] **Step 4: Move navigation and remove General ownership**

In `App.tsx`, remove AI URL Review from `policyNavigation`, add `aiUrlReviewNavigation`, and render it after `extensionNavigation` before Settings. Pass:

```tsx
<AIUrlReview urlVerdictSettings={data.url_verdict_settings} onUpdateUrlVerdict={updateUrlVerdict}/>
```

Remove URL-verdict props from `GeneralSettings` and remove its three URL-specific imports/instances. Keep Guardrail, Presidio, sensors, Browser Sensor, and core policies unchanged.

- [ ] **Step 5: Verify GREEN and commit**

```bash
node --test management/tests/ai-url-workspace-ui.test.mjs management/tests/reviewed-url-console-ui.test.mjs management/tests/ai-training-feedback-ui.test.mjs management/tests/url-verdict-console-ui.test.mjs
npm --prefix management run lint
npm --prefix management run build
git add management/src management/tests
git commit -m "feat: consolidate AI URL workspace"
```

Expected: all tests/lint/build pass.

### Task 2: Privacy-Safe Runtime Status

**Files:**
- Create: `management/server/url_classification_status.mjs`
- Create: `management/server/url_classification_status.test.mjs`
- Modify: `management/server/url_classification_routes.mjs`
- Modify: `management/server/index.mjs`
- Modify: `management/src/types.ts`
- Modify: `management/src/api.ts`
- Modify: `management/src/AIUrlReview.tsx`
- Modify: `management/tests/ai-url-workspace-ui.test.mjs`

**Interfaces:**
- `buildURLClassificationStatus({env, broker, evidence})` returns the closed status contract.
- `GET /api/url-classification/status` returns status without network inference or state mutation.
- `api.urlClassificationStatus()` supplies the Processing runtime summary.

- [ ] **Step 1: Write failing status tests**

Test valid HTTPS configuration, external HTTP rejection, missing tokens, invalid URLs, disabled defaults, and privacy:

```js
const status = buildURLClassificationStatus({env: {
  THEMIS_URL_CLASSIFICATION_ENABLED: '0',
  THEMIS_URL_CLASSIFICATION_FETCH_ENABLED: '0',
  THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'NGHKPC1002',
  THEMIS_URL_CLASSIFICATION_MODEL_URL: 'https://vllm.internal:8443',
  THEMIS_URL_CLASSIFICATION_MODEL: 'Qwen/Qwen3-4B-Instruct-2507',
  THEMIS_URL_CLASSIFICATION_MODEL_TOKEN: 'synthetic-token-value',
}, evidence: {enabled: false, status: 'disabled'}})
assert.equal(status.model.configured, true)
assert.equal(status.model.model_version, 'Qwen/Qwen3-4B-Instruct-2507')
assert.equal(status.model.endpoint_protocol, 'https')
assert.equal(status.collection.allowlisted_endpoints, 1)
assert.equal(JSON.stringify(status).includes('vllm.internal'), false)
assert.equal(JSON.stringify(status).includes('synthetic-token-value'), false)
```

Add route coverage proving `GET` returns the injected status and does not modify candidate/job arrays.

- [ ] **Step 2: Verify RED**

```bash
node --test management/server/url_classification_status.test.mjs management/server/url_classification_routes.test.mjs
```

Expected: missing status builder/route failures.

- [ ] **Step 3: Implement the pure builder and route**

Validate the model URL with the existing gateway rule: HTTPS outside loopback, HTTP only for loopback, no userinfo. Require a 16–256-character token and nonempty model ID. Return only:

```js
{
  collection: {enabled, allowlisted_endpoints},
  worker: {enabled},
  evidence: {enabled, status},
  model: {configured, model_version, endpoint_protocol},
  jobs: {pending, fetching, analyzing, suggested, abstained, failed, cancelled, approved, rejected, active, queued, workers, max_pending, last_error_class},
}
```

Add the authenticated status route using the injected runtime status. In `index.mjs`, call the builder with the current broker and cached evidence state; perform no fetch or inference.

- [ ] **Step 4: Add typed API and Processing status UI**

Add `UrlClassificationRuntimeStatus` to `types.ts` and:

```ts
urlClassificationStatus: () => request<UrlClassificationRuntimeStatus>('/api/url-classification/status'),
```

Load status on workspace mount/manual refresh. Show collection/scope, worker/queue, evidence, and model configured/version/protocol. Status failure remains local to Processing and never blocks candidate/job review.

- [ ] **Step 5: Verify GREEN and commit**

```bash
node --test management/server/url_classification_status.test.mjs management/server/url_classification_routes.test.mjs management/tests/ai-url-workspace-ui.test.mjs
npm --prefix management run lint
npm --prefix management run build
git add management/server management/src management/tests
git commit -m "feat: expose privacy-safe AI URL runtime status"
```

Expected: all checks pass; serialized status contains no URL/token values.

### Task 3: Full Verification

**Files:**
- Modify only regression-tested fixes exposed by the commands below.

- [ ] **Step 1: Run focused server and synthetic pipeline tests**

```bash
node --test --test-concurrency=1 management/server/url_candidate_scope.test.mjs management/server/url_candidate_routes.test.mjs management/server/url_classification_status.test.mjs management/server/url_classification_routes.test.mjs management/server/url_classification_pipeline.test.mjs
```

Expected: all pass, no candidate/job creation from status requests.

- [ ] **Step 2: Run authoritative Management gates**

```bash
node --test management/tests/*.test.mjs
npm --prefix management run lint
npm --prefix management run build
```

Expected: all UI contracts, lint, and build pass.

- [ ] **Step 3: Review the release diff and stop before deployment**

```bash
git diff --check
git status --short
git log -3 --oneline
```

Confirm no secret values, generated installers, data volumes, logs, production overrides, or unrelated documents are included. Do not deploy, start evidence/vLLM services, or enable AI gates without separate owner approval.
