# Governed AI Training Feedback Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add user-submitted URL category corrections/confirmations with separate dataset approval, audited rejection/revocation, and privacy-safe approved-only NDJSON export without changing operational enforcement or initiating training.

**Architecture:** A focused Management server module owns registry state and transitions; a route module owns the authenticated HTTP boundary; a focused React component owns the console workflow. The additive store remains independent of reviewed URL publication, signed policies, agents, Browser Sensor, and the URL provider.

**Tech Stack:** Node.js 22+ built-ins and `node:test`, React 19, TypeScript, Vite, Tailwind, GitHub Actions, Docker Compose.

## Global Constraints

- Use the approved spec `docs/superpowers/specs/2026-12-24-ai-training-feedback-design.md` as the contract.
- Training feedback and operational enforcement are independent; no feedback operation changes a reviewed entry, signed policy, provider verdict, or cache revision.
- No AI inference, webpage fetch, model notification, online training, adapter update, or automatic production feedback creation.
- Use existing `management-admin` identity; separate approval is an action, not a four-eyes/distinct-user system.
- Feedback is host-only and sourced from an existing reviewed entry; never accept arbitrary URLs or export paths, queries, endpoint IDs, credentials, or raw content.
- Registry limits: 500 entries, 1,500 audit records, 32 KiB request bodies, 4 MiB export, 500 returned audit rows.
- Registry `revision` advances on every mutation; `dataset_revision` advances only on approval and revocation.
- Do not modify agent, Browser Sensor, provider, deployment keys, tokens, or existing Compose customizations.
- Run the exact serial Management suite before pushing: `node --experimental-strip-types --test --test-concurrency=1 src/*.test.ts server/*.test.mjs tests/*.test.mjs`.
- Production deployment recreates only Management after CI and staging acceptance; current reviewed `bet.hkjc.com` revision 1 and gambling enforcement must remain intact.

## File Structure

| File | Responsibility |
|---|---|
| `management/server/ai_training_feedback.mjs` | Registry validation, transitions, duplicates, audit, export |
| `management/server/ai_training_feedback.test.mjs` | State, privacy, atomicity, capacity, persistence unit tests |
| `management/server/ai_training_feedback_routes.mjs` | Authenticated HTTP parsing and responses |
| `management/server/ai_training_feedback_routes.test.mjs` | Route status, persistence, NDJSON, error tests |
| `management/server/index.mjs` | Route and NDJSON response integration only |
| `management/src/types.ts` | Feedback DTOs |
| `management/src/api.ts` | JSON API and authenticated NDJSON download |
| `management/src/AiTrainingFeedback.tsx` | Console submission/review/revoke/export workflow |
| `management/src/Settings.tsx` | Place component below reviewed classifications |
| `management/tests/ai-training-feedback-ui.test.mjs` | UI/API integration contract tests |
| `docs/superpowers/plans/2026-12-25-ai-training-feedback.md` | This executable plan |

---

### Task 1: Registry Core and Unit Tests

**Files:**
- Create: `management/server/ai_training_feedback.mjs`
- Create: `management/server/ai_training_feedback.test.mjs`
- Consume: `management/server/reviewed_url_validation.mjs:21-37`

**Interfaces:**
- Consumes: `canonicalReviewedCategories(value): string[]`.
- Produces: `submitAIFeedback(store, input, actor?, clock?)`, `changeAIFeedback(store, id, action, actor?, clock?)`, `listAIFeedback(store)`, `auditAIFeedback(store, limit?)`, `exportAIFeedback(store, clock?)`.

- [ ] **Step 1: Write failing registry tests**

Create `management/server/ai_training_feedback.test.mjs` with these tests and the same fixture shape:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { submitAIFeedback, changeAIFeedback, listAIFeedback, auditAIFeedback, exportAIFeedback } from './ai_training_feedback.mjs'

function fixture() {
  return { reviewed_url_classifications: { revision: 1, updated_at: 'source', entries: [{ id: 'rv-bet', host: 'bet.hkjc.com', categories: ['gambling'], comment: 'source', source: 'manual', status: 'approved', created_at: 'source', updated_at: 'source', revision: 1 }], audit: [], publication: { published_revision: 1, status: 'published', error_class: '', updated_at: 'source' } } }
}
const clock = () => '2026-12-25T00:00:00.000Z'

test('pending feedback is non-enforcing and excluded from export until approval', () => {
  const store = fixture(), operational = JSON.stringify(store.reviewed_url_classifications)
  const pending = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Confirmed by human review.' }, 'management-admin', clock)
  assert.equal(pending.status, 'pending')
  assert.equal(pending.feedback_kind, 'confirmation')
  assert.equal(pending.host, 'bet.hkjc.com')
  assert.equal(listAIFeedback(store).revision, 1)
  assert.equal(exportAIFeedback(store, clock).record_count, 0)
  assert.equal(JSON.stringify(store.reviewed_url_classifications), operational)
  const approved = changeAIFeedback(store, pending.id, 'approve', 'management-admin', clock)
  assert.equal(approved.status, 'approved')
  const exported = exportAIFeedback(store, clock)
  assert.equal(exported.record_count, 1)
  assert.equal(exported.dataset_revision, 1)
  assert.match(exported.body, /"record_type":"url_category_feedback"/)
  assert.doesNotMatch(exported.body, /endpoint_id|query_string|webpage_body|model_prompt/)
})

test('rejection and revocation preserve audit and correct dataset revisions', () => {
  const store = fixture()
  const first = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'Correction one.' }, 'management-admin', clock)
  changeAIFeedback(store, first.id, 'reject', 'management-admin', clock)
  assert.equal(listAIFeedback(store).dataset_revision, 0)
  const second = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'Correction one.' }, 'management-admin', clock)
  changeAIFeedback(store, second.id, 'approve', 'management-admin', clock)
  changeAIFeedback(store, second.id, 'revoke', 'management-admin', clock)
  assert.equal(exportAIFeedback(store, clock).record_count, 0)
  assert.equal(listAIFeedback(store).dataset_revision, 2)
  assert.deepEqual(auditAIFeedback(store).map((item) => item.action), ['revoked', 'approved', 'submitted', 'rejected', 'submitted'])
})

test('duplicates invalid input and invalid transitions are atomic', () => {
  const store = fixture(), input = { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Same label.' }
  const pending = submitAIFeedback(store, input)
  const before = JSON.stringify(listAIFeedback(store))
  assert.throws(() => submitAIFeedback(store, input), (error) => error.statusCode === 409)
  assert.equal(JSON.stringify(listAIFeedback(store)), before)
  for (const invalid of [{ source_entry_id: 'missing', corrected_categories: ['news'], rationale: 'Missing.' }, { source_entry_id: 'rv-bet', corrected_categories: ['unknown'], rationale: 'Unknown.' }, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: '   ' }, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'two\nlines' }]) assert.throws(() => submitAIFeedback(store, invalid))
  assert.throws(() => changeAIFeedback(store, pending.id, 'revoke'), (error) => error.statusCode === 409)
})

test('serialized restart state is recovered without new mutations', () => {
  const store = fixture()
  const pending = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['business'], rationale: 'Offline example.' })
  changeAIFeedback(store, pending.id, 'approve')
  const restored = JSON.parse(JSON.stringify(store))
  assert.deepEqual(listAIFeedback(restored), listAIFeedback(store))
  assert.deepEqual(auditAIFeedback(restored), auditAIFeedback(store))
  assert.equal(exportAIFeedback(restored, clock).body, exportAIFeedback(store, clock).body)
})
```

Add a final capacity test that seeds 500 entries and 1,500 audit rows, then asserts a new submission throws `statusCode=413` and leaves revisions unchanged.

- [ ] **Step 2: Run tests and confirm RED**

Run from `management/`:

```bash
node --test server/ai_training_feedback.test.mjs
```

Expected: FAIL with `Cannot find module './ai_training_feedback.mjs'`.

- [ ] **Step 3: Implement the registry module**

Implement exactly these signatures and rules:

```js
import { randomUUID } from 'node:crypto'
import { canonicalReviewedCategories } from './reviewed_url_validation.mjs'

const maximumEntries = 500, maximumAudit = 1500, maximumExportBytes = 4 * 1024 * 1024
const clone = (value) => structuredClone(value)
const iso = () => new Date().toISOString()
function failure(message, statusCode = 400) { return Object.assign(new Error(message), { statusCode }) }
function ensure(store) {
  const current = store.ai_training_feedback ||= {}
  current.schema_version ||= 1; current.revision ||= 0; current.dataset_revision ||= 0
  current.entries ||= []; current.audit ||= []
  return current
}
function rationale(value) {
  if (typeof value !== 'string' || value.length > 500 || Buffer.byteLength(value, 'utf8') > 2000 || /[\x00\r\n]/.test(value)) throw failure('invalid feedback rationale')
  const normalized = value.trim()
  if (!normalized) throw failure('feedback rationale is required')
  return normalized
}
function categories(value) { return canonicalReviewedCategories(value).sort() }
function same(left, right) { return left.length === right.length && left.every((value, index) => value === right[index]) }
function appendAudit(state, entry, action, actor, fromStatus, timestamp) {
  if (state.audit.length >= maximumAudit) throw failure('AI feedback audit capacity exceeded', 413)
  state.audit.push({ id: randomUUID(), feedback_id: entry.id, host: entry.host, action, actor, from_status: fromStatus, to_status: entry.status, revision: state.revision, dataset_revision: state.dataset_revision, occurred_at: timestamp })
}
export function submitAIFeedback(store, input, actor = 'management-admin', clock = iso) {
  const state = ensure(store)
  if (state.entries.length >= maximumEntries || state.audit.length >= maximumAudit) throw failure('AI feedback registry capacity exceeded', 413)
  const source = store.reviewed_url_classifications?.entries?.find((entry) => entry.id === input?.source_entry_id)
  if (!source) throw failure('reviewed source classification not found', 404)
  const corrected = categories(input?.corrected_categories), why = rationale(input?.rationale), previous = categories(source.categories)
  if (state.entries.some((entry) => ['pending', 'approved'].includes(entry.status) && entry.source_entry_id === source.id && entry.source_revision === source.revision && same(entry.corrected_categories, corrected) && entry.rationale === why)) throw failure('duplicate active AI feedback', 409)
  state.revision += 1
  const timestamp = clock()
  const entry = { id: `tf-${randomUUID()}`, schema_version: 1, taxonomy_version: 'themis-url-taxonomy-v1', source_entry_id: source.id, source_revision: source.revision, host: source.host, previous_categories: previous, corrected_categories: corrected, feedback_kind: same(previous, corrected) ? 'confirmation' : 'correction', rationale: why, status: 'pending', actor, created_at: timestamp, updated_at: timestamp, created_revision: state.revision, decision_revision: 0, decision_actor: '', decided_at: '' }
  state.entries.push(entry); entry.status = 'pending'; appendAudit(state, entry, 'submitted', actor, 'new', timestamp)
  return clone(entry)
}
export function changeAIFeedback(store, id, action, actor = 'management-admin', clock = iso) {
  const state = ensure(store), entry = state.entries.find((item) => item.id === id)
  if (!entry) throw failure('AI feedback not found', 404)
  if (!['approve', 'reject', 'revoke'].includes(action)) throw failure('invalid AI feedback action')
  const expected = action === 'revoke' ? 'approved' : 'pending'
  if (entry.status !== expected) throw failure(`only ${expected} feedback can be ${action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'revoked'}`, 409)
  if (state.audit.length >= maximumAudit) throw failure('AI feedback audit capacity exceeded', 413)
  const previous = entry.status, timestamp = clock()
  state.revision += 1
  entry.status = action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'revoked'
  if (action === 'approve' || action === 'revoke') state.dataset_revision += 1
  entry.updated_at = timestamp; entry.decision_revision = state.revision; entry.decision_actor = actor; entry.decided_at = timestamp
  appendAudit(state, entry, action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'revoked', actor, previous, timestamp)
  return clone(entry)
}
export function listAIFeedback(store) { const state = ensure(store); return clone({ schema_version: state.schema_version, revision: state.revision, dataset_revision: state.dataset_revision, entries: state.entries }) }
export function auditAIFeedback(store, limit = 500) { return clone(ensure(store).audit.slice(-limit).reverse()) }
export function exportAIFeedback(store, clock = iso) {
  const state = ensure(store), approved = state.entries.filter((entry) => entry.status === 'approved').sort((left, right) => left.created_at.localeCompare(right.created_at) || left.id.localeCompare(right.id))
  const header = { record_type: 'dataset_header', schema_version: 1, taxonomy_version: 'themis-url-taxonomy-v1', dataset_revision: state.dataset_revision, exported_at: clock(), record_count: approved.length, training_use: 'offline_evaluation_or_fine_tuning_after_separate_governance' }
  const records = approved.map((entry) => ({ record_type: 'url_category_feedback', feedback_id: entry.id, host: entry.host, previous_categories: entry.previous_categories, corrected_categories: entry.corrected_categories, feedback_kind: entry.feedback_kind, rationale: entry.rationale, source_entry_id: entry.source_entry_id, source_revision: entry.source_revision, approved_by: entry.decision_actor, approved_at: entry.decided_at, created_revision: entry.created_revision, decision_revision: entry.decision_revision }))
  const body = `${[header, ...records].map((record) => JSON.stringify(record)).join('\n')}\n`
  if (Buffer.byteLength(body, 'utf8') > maximumExportBytes) throw failure('AI feedback export exceeds 4 MiB', 413)
  return { body, dataset_revision: state.dataset_revision, record_count: approved.length }
}
```

Do not add any provider, publisher, model, or policy call.

- [ ] **Step 4: Run tests and confirm GREEN**

Run: `node --test server/ai_training_feedback.test.mjs`
Expected: all registry tests pass with 0 failures.

- [ ] **Step 5: Commit**

```bash
git add management/server/ai_training_feedback.mjs management/server/ai_training_feedback.test.mjs
git commit -m "feat: add governed AI feedback registry"
```

---

### Task 2: Authenticated Routes and Management Integration

**Files:**
- Create: `management/server/ai_training_feedback_routes.mjs`
- Create: `management/server/ai_training_feedback_routes.test.mjs`
- Modify: `management/server/index.mjs` imports, response helpers, and reviewed-route vicinity

**Interfaces:**
- Consumes all Task 1 exports.
- Produces `handleAIFeedbackRequest(req, res, url, context): Promise<boolean>`; context contains `{store, persist, body(maximum), json(res,status,payload), ndjson(res,body,filename)}`.

- [ ] **Step 1: Write failing route tests**

Use a `call()` helper matching `reviewed_url_routes.test.mjs`. Cover this exact flow:

```js
const createdReviewed = { id: 'rv-bet', host: 'bet.hkjc.com', categories: ['gambling'], revision: 1, status: 'approved' }
const context = { store: { reviewed_url_classifications: { entries: [createdReviewed] } }, persists: 0, persist: async () => { context.persists++ } }
const submitted = await call(context, 'POST', '/api/ai-training-feedback', { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Confirmed.' })
assert.equal(submitted.status, 201)
assert.equal(submitted.payload.status, 'pending')
const pendingExport = await call(context, 'GET', '/api/ai-training-feedback/export')
assert.equal(pendingExport.ndjson.record_count, 0)
const approved = await call(context, 'PATCH', `/api/ai-training-feedback/${submitted.payload.id}`, { action: 'approve' })
assert.equal(approved.status, 200)
const approvedExport = await call(context, 'GET', '/api/ai-training-feedback/export')
assert.equal(approvedExport.ndjson.record_count, 1)
assert.equal(approvedExport.ndjson.filename, 'themis-url-feedback-r1.ndjson')
const list = await call(context, 'GET', '/api/ai-training-feedback')
assert.equal(Object.hasOwn(list.payload, 'audit'), false)
const audit = await call(context, 'GET', '/api/ai-training-feedback/audit')
assert.equal(audit.payload.audit[0].action, 'approved')
assert.equal(context.persists, 2)
```

Add route cases for unknown IDs (404), duplicate submission (409), invalid action (400/409 as appropriate), unmatched paths returning `false`, and an export-capacity error mapping to JSON HTTP 413 without an NDJSON partial response.

- [ ] **Step 2: Run route tests and confirm RED**

Run: `node --test server/ai_training_feedback_routes.test.mjs`
Expected: FAIL because the route module does not exist.

- [ ] **Step 3: Implement the route module**

```js
import { submitAIFeedback, changeAIFeedback, listAIFeedback, auditAIFeedback, exportAIFeedback } from './ai_training_feedback.mjs'
const actor = 'management-admin'
export async function handleAIFeedbackRequest(req, res, url, { store, persist, body, json, ndjson }) {
  const pathname = url.pathname
  if (pathname !== '/api/ai-training-feedback' && !pathname.startsWith('/api/ai-training-feedback/')) return false
  try {
    if (req.method === 'GET' && pathname === '/api/ai-training-feedback') { json(res, 200, listAIFeedback(store)); return true }
    if (req.method === 'POST' && pathname === '/api/ai-training-feedback') {
      const entry = submitAIFeedback(store, await body(32768), actor); await persist(store); json(res, 201, entry); return true
    }
    if (req.method === 'GET' && pathname === '/api/ai-training-feedback/audit') { json(res, 200, { audit: auditAIFeedback(store) }); return true }
    if (req.method === 'GET' && pathname === '/api/ai-training-feedback/export') {
      const result = exportAIFeedback(store); ndjson(res, result.body, `themis-url-feedback-r${result.dataset_revision}.ndjson`); return true
    }
    const match = pathname.match(/^\/api\/ai-training-feedback\/(tf-[0-9a-f-]+)$/)
    if (req.method === 'PATCH' && match) {
      const input = await body(32768), entry = changeAIFeedback(store, match[1], input.action, actor); await persist(store); json(res, 200, entry); return true
    }
    json(res, 404, { error: 'AI feedback route not found' })
  } catch (error) { json(res, error.statusCode || 400, { error: error.message }) }
  return true
}
```

Add to `index.mjs`:

```js
function ndjson(res, body, filename) {
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Content-Disposition': `attachment; filename="${filename}"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' })
  res.end(body)
}
```

Import the handler and place this before the reviewed URL handler:

```js
if (await handleAIFeedbackRequest(req, res, url, { store, persist, body: (maximum) => body(req, maximum), json, ndjson })) return
```

Do not add the path to public/SIC exemptions.

- [ ] **Step 4: Run route and existing reviewed-route tests**

```bash
node --test server/ai_training_feedback_routes.test.mjs server/reviewed_url_routes.test.mjs
```

Expected: all pass, 0 failures.

- [ ] **Step 5: Commit**

```bash
git add management/server/index.mjs management/server/ai_training_feedback_routes.mjs management/server/ai_training_feedback_routes.test.mjs
git commit -m "feat: expose governed AI feedback API"
```

---

### Task 3: Console, DTOs, and Download Client

**Files:**
- Modify: `management/src/types.ts` after reviewed URL DTOs
- Modify: `management/src/api.ts`
- Create: `management/src/AiTrainingFeedback.tsx`
- Modify: `management/src/Settings.tsx:8,35`
- Create: `management/tests/ai-training-feedback-ui.test.mjs`

**Interfaces:**
- Consumes Task 2 endpoints and existing `UrlCategorySelect`.
- Produces typed `api.aiTrainingFeedback*`, `api.exportAITrainingFeedback()`, and `<AiTrainingFeedback/>`.

- [ ] **Step 1: Write failing UI contract test**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
const component = readFileSync(new URL('../src/AiTrainingFeedback.tsx', import.meta.url), 'utf8')
const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
const settings = readFileSync(new URL('../src/Settings.tsx', import.meta.url), 'utf8')
test('console exposes governed feedback without enforcement or automatic training', () => {
  for (const label of ['Submit AI feedback', 'Approve for dataset', 'Revoke from dataset', 'Export approved dataset']) assert.ok(component.includes(label))
  assert.match(component, /does not change enforcement/)
  assert.match(component, /does not start training/)
  for (const route of ['/api/ai-training-feedback', '/api/ai-training-feedback/audit', '/api/ai-training-feedback/export']) assert.ok(api.includes(route))
  assert.ok(settings.includes('<AiTrainingFeedback/>'))
  assert.ok(component.includes('UrlCategorySelect'))
})
```

Run `node --test tests/ai-training-feedback-ui.test.mjs`; expected FAIL because the component is absent.

- [ ] **Step 2: Add exact DTOs**

```ts
export type AITrainingFeedbackStatus = 'pending' | 'approved' | 'rejected' | 'revoked'
export interface AITrainingFeedbackEntry { id: string; schema_version: number; taxonomy_version: string; source_entry_id: string; source_revision: number; host: string; previous_categories: string[]; corrected_categories: string[]; feedback_kind: 'correction' | 'confirmation'; rationale: string; status: AITrainingFeedbackStatus; actor: string; created_at: string; updated_at: string; created_revision: number; decision_revision: number; decision_actor: string; decided_at: string }
export interface AITrainingFeedbackList { schema_version: number; revision: number; dataset_revision: number; entries: AITrainingFeedbackEntry[] }
export interface AITrainingFeedbackAudit { id: string; feedback_id: string; host: string; action: string; actor: string; from_status: string; to_status: string; revision: number; dataset_revision: number; occurred_at: string }
```

- [ ] **Step 3: Add JSON and NDJSON client methods**

Import the DTOs and add this exact response-text download helper:

```ts
async function download(path: string): Promise<{ blob: Blob; filename: string }> {
  const response = await fetch(path)
  if (!response.ok) {
    const body = await response.json().catch(() => ({ error: `HTTP ${response.status}` }))
    throw new Error(body.error || `HTTP ${response.status}`)
  }
  const disposition = response.headers.get('Content-Disposition') || ''
  const matched = /filename="?([^";]+)"?/i.exec(disposition)?.[1]
  const filename = (matched || 'themis-url-feedback.ndjson').replace(/[^A-Za-z0-9._-]/g, '_')
  return { blob: await response.blob(), filename }
}
```

Add these API methods:

```ts
aiTrainingFeedback: () => request<AITrainingFeedbackList>('/api/ai-training-feedback'),
createAITrainingFeedback: (input: { source_entry_id: string; corrected_categories: string[]; rationale: string }) => request<AITrainingFeedbackEntry>('/api/ai-training-feedback', { method: 'POST', body: JSON.stringify(input) }),
updateAITrainingFeedback: (id: string, action: 'approve' | 'reject' | 'revoke') => request<AITrainingFeedbackEntry>(`/api/ai-training-feedback/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ action }) }),
aiTrainingFeedbackAudit: () => request<{ audit: AITrainingFeedbackAudit[] }>('/api/ai-training-feedback/audit'),
exportAITrainingFeedback: () => download('/api/ai-training-feedback/export'),
```

- [ ] **Step 4: Implement the focused console component**

Create `management/src/AiTrainingFeedback.tsx` with this complete implementation:

```tsx
import { useCallback, useEffect, useState } from 'react'
import { Download, GraduationCap, RefreshCw } from 'lucide-react'
import { api } from './api'
import type { AITrainingFeedbackAudit, AITrainingFeedbackEntry, AITrainingFeedbackList, ReviewedUrlEntry } from './types'
import { UrlCategorySelect } from './UrlCategorySelect'

const empty: AITrainingFeedbackList = { schema_version: 1, revision: 0, dataset_revision: 0, entries: [] }
const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200'

export function AiTrainingFeedback() {
  const [reviewed, setReviewed] = useState<ReviewedUrlEntry[]>([])
  const [data, setData] = useState<AITrainingFeedbackList>(empty), [audit, setAudit] = useState<AITrainingFeedbackAudit[]>([])
  const [source, setSource] = useState(''), [categories, setCategories] = useState<string[]>([]), [rationale, setRationale] = useState('')
  const [filter, setFilter] = useState('all'), [pending, setPending] = useState(false), [error, setError] = useState(''), [notice, setNotice] = useState('')
  const load = useCallback(async () => {
    const [urls, feedback, history] = await Promise.all([api.reviewedUrls(), api.aiTrainingFeedback(), api.aiTrainingFeedbackAudit()])
    setReviewed(urls.entries); setData(feedback); setAudit(history.audit)
  }, [])
  useEffect(() => { void load().catch((cause) => setError(cause instanceof Error ? cause.message : 'Unable to load AI feedback')) }, [load])
  useEffect(() => {
    if (!source && reviewed.length) { setSource(reviewed[0].id); setCategories(reviewed[0].categories) }
  }, [reviewed, source])
  const choose = (id: string) => {
    setSource(id)
    setCategories(reviewed.find((entry) => entry.id === id)?.categories || [])
  }
  const run = async (operation: () => Promise<unknown>, message: string) => {
    setPending(true); setError(''); setNotice('')
    try { await operation(); setNotice(message) }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'AI feedback operation failed') }
    finally { await load().catch(() => undefined); setPending(false) }
  }
  const download = () => void run(async () => {
    const result = await api.exportAITrainingFeedback(), url = URL.createObjectURL(result.blob), anchor = document.createElement('a')
    try { anchor.href = url; anchor.download = result.filename; document.body.appendChild(anchor); anchor.click() }
    finally { anchor.remove(); URL.revokeObjectURL(url) }
  }, 'Approved dataset exported.')
  const entries = data.entries.filter((entry) => filter === 'all' || entry.status === filter)
  return <section aria-label="AI URL training feedback" className="space-y-5 rounded-xl border border-slate-800 p-5">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><GraduationCap size={17} className="text-teal-300"/>AI URL training feedback</h3><p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">AI feedback does not change enforcement. Dataset approval does not start training. Only separately approved records enter the offline export.</p></div><button type="button" aria-label="Reload AI feedback" disabled={pending} onClick={() => void run(async () => undefined, 'AI feedback reloaded.')} className="grid size-10 place-items-center rounded-lg border border-slate-700"><RefreshCw size={15}/></button></div>
    <div className="grid gap-2 rounded-lg border border-slate-800 p-3 text-xs text-slate-400 sm:grid-cols-2"><span>Registry revision: {data.revision}</span><span>Dataset revision: {data.dataset_revision}</span></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {notice && <div role="status" className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-sm text-teal-200">{notice}</div>}
    <div className="space-y-4 rounded-lg border border-slate-800 p-4"><h4 className="text-sm font-medium text-slate-200">Submit corrected or confirmed categories</h4>
      <label className="block text-xs text-slate-400">Reviewed source<select aria-label="AI feedback reviewed source" value={source} onChange={(event) => choose(event.target.value)} className={inputClass}>{reviewed.map((entry) => <option key={entry.id} value={entry.id}>{entry.host} · {entry.status} · revision {entry.revision}</option>)}</select></label>
      <UrlCategorySelect selected={categories} onChange={setCategories} excludedIds={['unknown', 'uncategorized']}/>
      <label className="block text-xs text-slate-400">Required rationale<input value={rationale} maxLength={500} onChange={(event) => setRationale(event.target.value)} className={inputClass}/></label>
      <button type="button" disabled={pending || !source || !categories.length || !rationale.trim()} onClick={() => void run(async () => { await api.createAITrainingFeedback({ source_entry_id: source, corrected_categories: categories, rationale }); setRationale('') }, 'AI feedback submitted for separate dataset review.')} className="min-h-10 rounded-lg bg-teal-300 px-4 text-xs font-semibold text-[#082023] disabled:opacity-40">Submit AI feedback</button>
    </div>
    <div className="flex flex-wrap items-center justify-between gap-3"><select aria-label="Filter AI feedback status" value={filter} onChange={(event) => setFilter(event.target.value)} className="min-h-10 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs"><option value="all">All statuses</option>{['pending','approved','rejected','revoked'].map((status) => <option key={status}>{status}</option>)}</select><button type="button" disabled={pending} onClick={download} className="flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs"><Download size={14}/>Export approved dataset</button></div>
    <div className="divide-y divide-slate-800">{entries.map((entry: AITrainingFeedbackEntry) => <article key={entry.id} className="grid gap-3 py-4 lg:grid-cols-[1fr_auto]"><div><div className="flex flex-wrap items-center gap-2"><span className="font-mono text-sm text-slate-100">{entry.host}</span><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase text-slate-400">{entry.status}</span><span className="text-[10px] text-teal-200">{entry.feedback_kind}</span></div><p className="mt-1 text-xs text-teal-200">{entry.previous_categories.join(', ')} → {entry.corrected_categories.join(', ')}</p><p className="mt-1 text-xs text-slate-500">Source revision {entry.source_revision} · {entry.rationale}</p></div><div className="flex flex-wrap gap-2">{entry.status === 'pending' && <><button type="button" disabled={pending} onClick={() => void run(() => api.updateAITrainingFeedback(entry.id, 'approve'), `${entry.host} approved for dataset export.`)} className="min-h-9 rounded bg-teal-300 px-3 text-xs text-[#082023]">Approve for dataset</button><button type="button" disabled={pending} onClick={() => void run(() => api.updateAITrainingFeedback(entry.id, 'reject'), `${entry.host} feedback rejected.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Reject</button></>}{entry.status === 'approved' && <button type="button" disabled={pending} onClick={() => void run(() => api.updateAITrainingFeedback(entry.id, 'revoke'), `${entry.host} revoked from future exports.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Revoke from dataset</button>}</div></article>)}{!entries.length && <p className="py-6 text-sm text-slate-500">No AI feedback matches this filter.</p>}</div>
    <details className="rounded-lg border border-slate-800 p-4"><summary className="cursor-pointer text-sm text-slate-300">AI feedback audit ({audit.length})</summary><div className="mt-3 max-h-80 space-y-2 overflow-y-auto">{audit.map((item) => <p key={item.id} className="text-xs text-slate-500">{item.occurred_at} · {item.actor} · {item.action} · {item.host} · registry {item.revision} · dataset {item.dataset_revision}</p>)}</div></details>
  </section>
}
```

Import and place `<AiTrainingFeedback/>` immediately after `<ReviewedUrlClassifications/>` in `Settings.tsx`.

- [ ] **Step 5: Run UI test, lint, and build**

```bash
node --test tests/ai-training-feedback-ui.test.mjs
npm run lint
npm run build
```

Expected: all pass with no TypeScript or ESLint errors.

- [ ] **Step 6: Commit**

```bash
git add management/src/types.ts management/src/api.ts management/src/AiTrainingFeedback.tsx management/src/Settings.tsx management/tests/ai-training-feedback-ui.test.mjs
git commit -m "feat: add AI feedback console and dataset export"
```

---

### Task 4: Full Verification, Review, CI, and Merge

**Files:**
- Verify all Task 1–3 files; no unrelated source changes.

- [ ] **Step 1: Run focused and complete local gates**

```bash
cd management
node --test server/ai_training_feedback.test.mjs server/ai_training_feedback_routes.test.mjs tests/ai-training-feedback-ui.test.mjs
node --experimental-strip-types --test --test-concurrency=1 src/*.test.ts server/*.test.mjs tests/*.test.mjs
npm run lint
npm run build
cd ..
git diff --check
git status --short
```

Expected: 0 failed tests, clean lint/build, and only intentional feature files plus pre-existing `agent/.cache/`.

- [ ] **Step 2: Review the complete diff**

```bash
git diff origin/main...HEAD --stat
git diff origin/main...HEAD -- management/server management/src management/tests
```

Require: no model/provider/policy calls in feedback modules; no public route exemption; no sensitive export fields; no unrelated edits. Use `superpowers:requesting-code-review` and address valid findings with regression tests before proceeding.

- [ ] **Step 3: Push and create the PR**

```bash
git push -u origin feature/ai-training-feedback
gh pr create --title 'Add governed AI URL training feedback' --body 'Adds independent category feedback with separate dataset approval, audit/revocation, and approved-only NDJSON export. No enforcement or automatic training changes.'
gh pr checks --watch
```

Expected: agent, Management, Browser Sensor, and observability jobs all pass.

- [ ] **Step 4: Merge and capture the exact release**

```bash
gh pr merge --merge
git switch main
git pull --ff-only origin main
git rev-parse HEAD
```

Record the printed merge SHA as `RELEASE` for all subsequent image tags and evidence. Do not deploy the branch tip.

---

### Task 5: Staging Acceptance and Management-Only Production Rollout

**Files:**
- Create outside the repository: `ai-training-feedback-staging-results.md`
- Create outside the repository: `ai-training-feedback-production-results.md`

- [ ] **Step 1: Build a disposable staging image from `RELEASE`**

Use `superpowers:ssh-transfer` for the source archive and `superpowers:ssh-exec` for bounded remote commands. From the repository at the merged SHA, run:

```bash
test -n "$RELEASE"
SHORT=$(git rev-parse --short=7 "$RELEASE")
mkdir -p .cache/ai-feedback-release
git archive --format=tar.gz -o ".cache/ai-feedback-release/source-$SHORT.tar.gz" "$RELEASE"
sha256sum ".cache/ai-feedback-release/source-$SHORT.tar.gz"
scp ".cache/ai-feedback-release/source-$SHORT.tar.gz" "tsupport@10.128.1.93:/home/tsupport/ai-feedback-source-$SHORT.tar.gz"
ssh -n -o BatchMode=yes tsupport@10.128.1.93 "install -d '/home/tsupport/ai-feedback-$SHORT' && tar -xzf '/home/tsupport/ai-feedback-source-$SHORT.tar.gz' -C '/home/tsupport/ai-feedback-$SHORT' && docker build -f '/home/tsupport/ai-feedback-$SHORT/deploy/management.Dockerfile' -t 'themis-management:$SHORT-ai-feedback-staging' '/home/tsupport/ai-feedback-$SHORT' && docker image inspect --format '{{.Id}}' 'themis-management:$SHORT-ai-feedback-staging'"
```

Record the printed image ID and source archive SHA-256.

- [ ] **Step 2: Run staging lifecycle acceptance**

Start a disposable Management container with fresh `/data`, a loopback-only port, a test-only token, and no production keys/volumes. Through its authenticated API:

1. Create a pending reviewed source for `https://feedback.example/` with category `business`; do not approve it or configure a provider.
2. Submit feedback changing it to `news` with rationale `Disposable staging correction.`
3. Require pending export `record_count=0` and unchanged reviewed source JSON.
4. Approve feedback; require export `record_count=1`, dataset revision 1, and one NDJSON record for `feedback.example`.
5. Revoke feedback; require export `record_count=0`, dataset revision 2, and preserved audit history.
6. Restart the disposable container and require identical registry revisions, entries, and audit.
7. Stop the disposable container and remove only its disposable volume.

Write actual requests, responses, image ID, and cleanup proof to `ai-training-feedback-staging-results.md`.

- [ ] **Step 3: Back up production and record rollback inputs**

On `10.128.1.93`, create a mode-0700 backup directory under `/home/tsupport/themis-production-backups/`. Copy `themis-management-1:/data/.` into it, archive/checksum the copy, and record:

- Current Management image ID and container ID.
- `themis_themis_management_data` mount.
- Current Compose chain and unrelated container IDs.
- Reviewed `bet.hkjc.com` revision 1/publication status.
- Endpoint `0.1.27`, SIC trust, and current policy status.

Require reviewed revision 1 and provider `themis-reviewed` entry count 1 before proceeding.

- [ ] **Step 4: Recreate only Management**

Tag the verified staging image as `themis-management:latest`, then run:

```bash
cd /home/tsupport/Themis/deploy
docker compose \
  -f compose.yaml -f semantic.compose.yaml -f supabase.compose.yaml \
  -f compose.local.yaml -f compose.internal-sic.yaml \
  -f compose.url-verdict.local.yaml \
  --profile url-verdict --profile sic --profile semantic --profile supabase \
  up -d --no-deps --no-build management
```

Require the command to exit 0 and Management to become healthy. Do not recreate provider, Management Edge, Gateway, or any other service.

- [ ] **Step 5: Verify production without creating feedback**

Through authenticated Management APIs require:

- Feedback registry `revision=0`, `dataset_revision=0`, `entries=[]`, `audit=[]`.
- NDJSON export succeeds with header `record_count=0`.
- Settings → General contains **Submit AI feedback** and **Export approved dataset**.
- `bet.hkjc.com` remains approved `gambling`, reviewed/publication revision 1, provider source entry count 1.
- Existing policies, Browser Sensor 0.2.1 metadata, deterministic feeds, and `update_enabled=true` remain intact.
- `NGHKPC1002` remains agent `0.1.27`, online, SIC `trust=established`, and `policy_status=current`.
- All unrelated container IDs and mounts are unchanged.

Fast-forward `/home/tsupport/Themis` to `origin/main` only after health passes; never reset or clean custom deployment files.

- [ ] **Step 6: Record evidence and rollback readiness**

Write actual release/image IDs, health, backup/checksum paths, registry-empty proof, reviewed/provider state, endpoint health, unrelated-container comparison, and cleanup to `ai-training-feedback-production-results.md`.

Rollback is retagging the recorded old Management image and recreating only Management with the same Compose chain. Preserve the current data volume and additive registry; do not roll back provider or endpoint components.

- [ ] **Step 7: Final verification**

Use `superpowers:verification-before-completion`. Re-run final Management health, registry-empty/export-zero, reviewed revision 1, provider source count 1, endpoint current-policy/SIC, and disposable-resource cleanup checks before claiming completion.
