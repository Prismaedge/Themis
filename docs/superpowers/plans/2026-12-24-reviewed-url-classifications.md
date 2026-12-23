# Reviewed URL Classifications and Bulk Import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add host-only custom URL classifications that require review, support atomic CSV import, publish revisioned snapshots to the central verdict provider without erasing feed evidence, and refresh endpoint caches through signed policy synchronization.

**Architecture:** Management owns pending/approved/rejected/revoked records, audit, CSV validation, and a serialized publication queue. The Go provider stores approved host/category rows as the independent `themis-reviewed` source, preserving deterministic feed categories during lookup. A signed monotonically increasing revision triggers endpoint verdict-cache invalidation.

**Tech Stack:** Node.js 26 Management API, React 19/TypeScript/Vite, Go 1.26, SQLite, existing SIC relay and Ed25519 signed policy manifests, existing JSON store persistence.

## Global Constraints

- Base implementation on `main` merge commit `d42e27eae0a6b604d9198cd3f26ed485603e04a1`; create an isolated feature branch/worktree at execution time.
- Every imported or manually submitted classification starts `pending`; only `approved` entries are published. Approving and revoking increment a `uint64` revision.
- Current Management has one administrative identity; audit actor is the literal `management-admin`. Do not claim multi-user RBAC or verified individual reviewer names.
- Default destination scope is host-only. Strip paths, queries, fragments, and credentials. Reject IP literals; single-label hostnames require explicit `allow_internal=true`.
- Canonical categories come from one shared JSON catalog. `unknown` and `uncategorized` are not valid reviewed labels.
- CSV is UTF-8 JSON-wrapped text, maximum 1 MiB and 1,000 data rows. Columns are `url,categories,comment`; `category` is accepted as an alias for `categories`; multiple labels use `|`. Any row error aborts the entire import with no partial writes.
- Approved store capacity is 10,000 hosts and 1–16 categories per host. Provider request body limit is 8 MiB.
- Reviewed rows are additive evidence. They never delete or suppress UT1/phishing/security categories. False-positive suppression is outside this plan.
- Provider source is exactly `themis-reviewed`; publication is monotonic, idempotent for an identical revision/payload, and rejects stale or conflicting revisions.
- Publication failure preserves Management records and the last provider snapshot. Management startup reconciles the current snapshot without preventing Management startup on provider outage.
- Existing `/v1/verdict` and `/api/url-verdict/lookup` response schemas remain compatible. The reviewed revision uses a separately signed top-level manifest; the existing `browser_sensor` object is unchanged so older agents do not reject a reconstructed payload mismatch. New agents invalidate cached verdicts only when the revision increases.
- Do not enable scheduled feed updates, change production policies/caches/registrations, rebuild production containers, or deploy installers as part of implementation and isolated acceptance.
- Run all Git commits from the repository root. No generated `dist`, databases, tokens, local configuration, or `.cache` evidence is committed.

## File Structure

- Create `management/server/url_category_catalog.json`: single canonical taxonomy source copied from the existing TypeScript catalog.
- Modify `management/src/urlCategoryCatalog.ts` and `management/tsconfig.app.json`: consume the shared JSON while preserving exports.
- Create `management/server/reviewed_url_validation.mjs`: destination/category validation and bounded CSV parser.
- Create `management/server/reviewed_url_classifications.mjs`: state lifecycle, atomic import, snapshots, and audit.
- Create `management/server/reviewed_url_publisher.mjs`: serialized provider publication and restart reconciliation.
- Create `management/server/reviewed_url_routes.mjs`: administrative HTTP boundary.
- Modify `management/server/url_verdict.mjs` and `index.mjs`: provider call, route wiring, startup reconciliation, and signed revision.
- Modify `agent/themis/urlfeed/store.go`, `server.go`, and tests: revisioned reviewed source and authenticated `PUT /v1/reviewed`.
- Modify `agent/cmd/themis/policy.go`, `agent/themis/browser_snapshot.go`, and `agent/themis/url_verdict.go`: signed revision and cache invalidation.
- Create `management/src/ReviewedUrlClassifications.tsx`; modify `types.ts`, `api.ts`, and `Settings.tsx`: console workflow.
- Create focused Node/Go/UI tests and untracked `.cache/reviewed-url-classification-acceptance/` evidence.

---

### Task 1: Shared Taxonomy and Input Validation

**Files:**
- Create: `management/server/url_category_catalog.json`
- Modify: `management/src/urlCategoryCatalog.ts`, `management/tsconfig.app.json`
- Create: `management/server/reviewed_url_validation.mjs`
- Test: `management/server/reviewed_url_validation.test.mjs`

**Interfaces:**
- `normalizeReviewedDestination(raw, allowInternal = false) -> { host, url_scope: 'host' }`
- `canonicalReviewedCategories(value) -> string[]`
- `normalizeReviewedComment(value) -> string`
- `parseReviewedCSV(content) -> Array<{ row, url, categories, comment }>`

- [ ] **Step 1: Extract the existing catalog without manual retyping**

Run from `management`:

```bash
node --input-type=module <<'NODE'
import { readFileSync, writeFileSync } from 'node:fs'
import ts from 'typescript'
const source = readFileSync('src/urlCategoryCatalog.ts', 'utf8')
const output = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
const module = await import(`data:text/javascript;base64,${Buffer.from(output).toString('base64')}`)
writeFileSync('server/url_category_catalog.json', `${JSON.stringify(module.urlCategoryCatalog, null, 2)}\n`)
console.log(`Wrote ${module.urlCategoryCatalog.length} canonical categories`)
NODE
```

Expected: exactly 60 current canonical entries, with output content identical to the pre-change TypeScript array.

Replace the array in `urlCategoryCatalog.ts` with:

```ts
import catalog from '../server/url_category_catalog.json'
```

and change the declaration to:

```ts
export const urlCategoryCatalog: UrlCategory[] = catalog
```

Keep `UrlCategory`, `urlCategoryGroups`, and `categoriesForSelection` exports unchanged. Add to `tsconfig.app.json.compilerOptions`:

```json
"resolveJsonModule": true,
```

- [ ] **Step 2: Write failing validation tests**

Create `reviewed_url_validation.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { canonicalReviewedCategories, normalizeReviewedComment, normalizeReviewedDestination, parseReviewedCSV } from './reviewed_url_validation.mjs'

test('host-only normalization strips private URL parts and rejects unsafe destinations', () => {
  assert.deepEqual(normalizeReviewedDestination(' HTTPS://Example.COM:443/path?q=secret#fragment '), { host: 'example.com', url_scope: 'host' })
  assert.equal(normalizeReviewedDestination('https://bücher.example/').host, 'xn--bcher-kva.example')
  assert.equal(normalizeReviewedDestination('https://intranet/', true).host, 'intranet')
  for (const value of ['file:///etc/passwd', 'https://user:pass@example.com/', 'https://127.0.0.1/', 'https://[::1]/', 'https://intranet/']) assert.throws(() => normalizeReviewedDestination(value))
})

test('reviewed categories are canonical, bounded, and never unknown', () => {
  assert.deepEqual(canonicalReviewedCategories(['gambling', 'adult_content', 'gambling']), ['gambling', 'adult_content'])
  assert.throws(() => canonicalReviewedCategories(['unknown']), /not reviewable/)
  assert.throws(() => canonicalReviewedCategories(['not-a-category']), /canonical/)
  assert.throws(() => canonicalReviewedCategories([]), /1–16/)
  assert.equal(normalizeReviewedComment('  Reviewed by security  '), 'Reviewed by security')
  assert.throws(() => normalizeReviewedComment('bad\ncomment'), /comment/)
})

test('CSV parser handles quotes, aliases, CRLF, and multi-label rows', () => {
  const rows = parseReviewedCSV('url,category,comment\r\nhttps://bet.hkjc.com/zh/,gambling,"HKJC, reviewed"\r\nhttps://example.com/,news|business,Second\r\n')
  assert.deepEqual(rows, [
    { row: 2, url: 'https://bet.hkjc.com/zh/', categories: ['gambling'], comment: 'HKJC, reviewed' },
    { row: 3, url: 'https://example.com/', categories: ['news', 'business'], comment: 'Second' },
  ])
  assert.throws(() => parseReviewedCSV('url,categories,comment\nhttps://example.com/,unknown,x'), /not reviewable/)
  assert.throws(() => parseReviewedCSV('url,categories,comment\n"unterminated'), /quote/)
})
```

Run from `management`:

```bash
node --test server/reviewed_url_validation.test.mjs
```

Expected: `ERR_MODULE_NOT_FOUND` for the validation module.

- [ ] **Step 3: Implement validation and the CSV parser**

Create `reviewed_url_validation.mjs`:

```js
import { readFileSync } from 'node:fs'
import { isIP } from 'node:net'

const catalog = JSON.parse(readFileSync(new URL('./url_category_catalog.json', import.meta.url), 'utf8'))
const canonical = new Set(catalog.map((item) => item.id))
const maximumCSVBytes = 1024 * 1024
const maximumCSVRows = 1000

export function normalizeReviewedDestination(raw, allowInternal = false) {
  if (typeof raw !== 'string' || raw.length > 2048) throw new Error('invalid destination URL')
  const parsed = new URL(raw.trim())
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('destination requires HTTP(S) without credentials')
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  const ip = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
  if (!host || isIP(ip)) throw new Error('IP-literal destinations are not supported')
  if (!allowInternal && !host.includes('.')) throw new Error('internal single-label hosts require explicit approval')
  for (const label of host.split('.')) if (!/^[a-z0-9-]{1,63}$/.test(label) || label.startsWith('-') || label.endsWith('-')) throw new Error('invalid destination hostname')
  return { host, url_scope: 'host' }
}

export function canonicalReviewedCategories(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) throw new Error('1–16 categories are required')
  const result = []
  for (const item of value) {
    if (typeof item !== 'string' || item.length > 64) throw new Error('category is not canonical')
    const category = item.trim().toLowerCase()
    if (!canonical.has(category)) throw new Error(`category is not canonical: ${category}`)
    if (['unknown', 'uncategorized'].includes(category)) throw new Error(`${category} is not reviewable`)
    if (!result.includes(category)) result.push(category)
  }
  return result
}

export function normalizeReviewedComment(value) {
  if (value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 500 || /[\x00\r\n]/.test(value)) throw new Error('invalid review comment')
  return value.trim()
}

function rowsFromCSV(text) {
  const rows = []
  let row = [], field = '', quoted = false
  const pushRow = () => { row.push(field); if (row.some((item) => item.trim())) rows.push(row); row = []; field = '' }
  for (let index = 0; index < text.length; index++) {
    const character = text[index]
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') { field += '"'; index++ }
      else if (character === '"') quoted = false
      else if (character === '\r' || character === '\n') throw new Error('multiline CSV fields are not supported')
      else field += character
    } else if (character === '"' && field === '') quoted = true
    else if (character === '"') throw new Error('invalid CSV quote')
    else if (character === ',') { row.push(field); field = '' }
    else if (character === '\n') pushRow()
    else if (character !== '\r') field += character
  }
  if (quoted) throw new Error('unterminated CSV quote')
  if (field || row.length) pushRow()
  return rows
}

export function parseReviewedCSV(content) {
  if (typeof content !== 'string' || Buffer.byteLength(content, 'utf8') > maximumCSVBytes) throw new Error('CSV import exceeds 1 MiB')
  const rows = rowsFromCSV(content.replace(/^\uFEFF/, ''))
  if (!rows.length || rows.length - 1 > maximumCSVRows) throw new Error('CSV requires 1–1000 data rows')
  const header = rows[0].map((item) => item.trim().toLowerCase())
  const urlColumn = header.indexOf('url'), categoriesColumn = Math.max(header.indexOf('categories'), header.indexOf('category')), commentColumn = header.indexOf('comment')
  if (urlColumn < 0 || categoriesColumn < 0) throw new Error('CSV requires url and categories columns')
  return rows.slice(1).map((values, index) => {
    const row = index + 2
    try {
      return {
        row,
        url: (values[urlColumn] || '').trim(),
        categories: canonicalReviewedCategories((values[categoriesColumn] || '').split('|').map((item) => item.trim()).filter(Boolean)),
        comment: normalizeReviewedComment(commentColumn >= 0 ? values[commentColumn] : ''),
      }
    } catch (error) { throw Object.assign(new Error(`row ${row}: ${error.message}`), { row }) }
  })
}
```

- [ ] **Step 4: Run validation, taxonomy, lint, and build gates**

Run from `management`:

```bash
node --test server/reviewed_url_validation.test.mjs
node --test tests/url-category-ui.test.mjs
npm run lint
npm run build
```

Expected: all pass and the category selector retains its existing labels/groups.

- [ ] **Step 5: Commit Task 1**

```bash
git add management/server/url_category_catalog.json management/server/reviewed_url_validation.mjs management/server/reviewed_url_validation.test.mjs management/src/urlCategoryCatalog.ts management/tsconfig.app.json
git commit -m "feat: add reviewed URL classification validation"
```

---

### Task 2: Review Lifecycle, Atomic Import, Snapshots, and Audit

**Files:**
- Create: `management/server/reviewed_url_classifications.mjs`
- Test: `management/server/reviewed_url_classifications.test.mjs`
- Consumes: Task 1 validation functions

**Interfaces:**
- `ensureReviewedState(store)` initializes `{ revision, updated_at, entries, audit, publication }` without network access.
- `submitReviewed(store, input, actor = 'management-admin')`
- `importReviewed(store, content, actor = 'management-admin', allowInternal = false)`
- `changeReviewed(store, id, action, input = {}, actor = 'management-admin')`
- `reviewedSnapshot(store) -> { revision, entries: [{ host, categories }] }`
- `getReviewedPolicyMetadata(store) -> { revision, updated_at }`
- `recordReviewedPublication(store, status, errorClass = '', publishedRevision = currentRevision)`
- `reviewedList(store) -> structured clone of state`

- [ ] **Step 1: Write lifecycle tests**

Create `reviewed_url_classifications.test.mjs` with these exact behavioral cases:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { changeReviewed, importReviewed, reviewedList, reviewedSnapshot, submitReviewed } from './reviewed_url_classifications.mjs'

test('pending entries publish only after approval and revoke removes them', () => {
  const store = {}
  const entry = submitReviewed(store, { url: 'https://bet.hkjc.com/zh/?private=1', categories: ['gambling'], comment: 'HKJC review' })
  assert.equal(entry.host, 'bet.hkjc.com')
  assert.equal(entry.status, 'pending')
  assert.deepEqual(reviewedSnapshot(store), { revision: 0, entries: [] })
  assert.equal(JSON.stringify(store).includes('private=1'), false)
  changeReviewed(store, entry.id, 'approve')
  assert.deepEqual(reviewedSnapshot(store), { revision: 1, entries: [{ host: 'bet.hkjc.com', categories: ['gambling'] }] })
  changeReviewed(store, entry.id, 'revoke')
  assert.deepEqual(reviewedSnapshot(store), { revision: 2, entries: [] })
  assert.deepEqual(reviewedList(store).audit.map((item) => item.action), ['submitted', 'approved', 'revoked'])
  assert.ok(reviewedList(store).audit.every((item) => item.actor === 'management-admin'))
})

test('CSV import is atomic and rejects active duplicates and row errors', () => {
  const store = {}
  const result = importReviewed(store, 'url,categories,comment\nhttps://one.example/,news,One\nhttps://two.example/,business|news,Two')
  assert.equal(result.imported, 2)
  assert.equal(reviewedList(store).entries.length, 2)
  assert.throws(() => importReviewed(store, 'url,categories,comment\nhttps://three.example/,news,Three\nhttps://bad/,not-a-label,Bad'), /row 3/)
  assert.equal(reviewedList(store).entries.length, 2)
  assert.throws(() => importReviewed(store, 'url,categories,comment\nhttps://one.example/,business,Duplicate'), /already exists/)
  assert.equal(reviewedSnapshot(store).revision, 0)
})

test('pending edits do not publish and approved entries cannot be edited silently', () => {
  const store = {}
  const entry = submitReviewed(store, { url: 'https://example.com/', categories: ['news'] })
  changeReviewed(store, entry.id, 'edit', { categories: ['business', 'news'], comment: 'Corrected' })
  assert.deepEqual(reviewedList(store).entries[0].categories, ['business', 'news'])
  assert.equal(reviewedSnapshot(store).revision, 0)
  changeReviewed(store, entry.id, 'approve')
  assert.throws(() => changeReviewed(store, entry.id, 'edit', { categories: ['finance'] }), /pending/)
})
```

Run and expect `ERR_MODULE_NOT_FOUND` before implementation.

- [ ] **Step 2: Implement the lifecycle module**

Create `reviewed_url_classifications.mjs` with the following complete implementation:

```js
import { randomUUID } from 'node:crypto'
import { canonicalReviewedCategories, normalizeReviewedComment, normalizeReviewedDestination, parseReviewedCSV } from './reviewed_url_validation.mjs'

const active = new Set(['pending', 'approved'])
const now = () => new Date().toISOString()
const clone = (value) => structuredClone(value)

export function ensureReviewedState(store) {
  const current = store.reviewed_url_classifications ||= {}
  current.revision ||= 0
  current.updated_at ||= ''
  current.entries ||= []
  current.audit ||= []
  current.publication ||= { published_revision: 0, status: 'never', error_class: '', updated_at: '' }
  return current
}

function audit(state, entry, action, actor, fromStatus, toStatus) {
  state.audit.push({ id: randomUUID(), entry_id: entry.id, host: entry.host, action, actor, from_status: fromStatus, to_status: toStatus, revision: state.revision, occurred_at: now() })
}

function insert(store, input, source, actor) {
  const state = ensureReviewedState(store)
  const destination = normalizeReviewedDestination(input.url, input.allow_internal === true)
  const categories = canonicalReviewedCategories(input.categories)
  const comment = normalizeReviewedComment(input.comment)
  const duplicate = state.entries.find((entry) => entry.host === destination.host && active.has(entry.status))
  if (duplicate) throw new Error(`active classification already exists for ${destination.host}`)
  let entry = state.entries.find((item) => item.host === destination.host)
  const previous = entry?.status || 'new'
  if (entry) {
    Object.assign(entry, { categories, comment, source, status: 'pending', updated_at: now() })
  } else {
    if (state.entries.filter((item) => item.status === 'approved').length >= 10000) throw new Error('reviewed classification capacity reached')
    entry = { id: `rv-${randomUUID()}`, host: destination.host, url_scope: 'host', categories, comment, source, status: 'pending', created_at: now(), updated_at: now(), revision: 0 }
    state.entries.push(entry)
  }
  audit(state, entry, previous === 'new' ? 'submitted' : 'resubmitted', actor, previous, 'pending')
  return clone(entry)
}

export function submitReviewed(store, input, actor = 'management-admin') {
  return insert(store, input, 'manual', actor)
}

export function importReviewed(store, content, actor = 'management-admin', allowInternal = false) {
  let rows
  try { rows = parseReviewedCSV(content) }
  catch (error) { throw Object.assign(error, { row_errors: [{ row: error.row || 1, message: error.message }] }) }
  const state = ensureReviewedState(store)
  const seen = new Set()
  for (const row of rows) {
    try {
      const { host } = normalizeReviewedDestination(row.url, allowInternal)
      if (seen.has(host) || state.entries.some((entry) => entry.host === host && active.has(entry.status))) throw new Error('active classification already exists')
      seen.add(host)
    } catch (error) { throw Object.assign(new Error(`row ${row.row}: ${error.message}`), { row: row.row, row_errors: [{ row: row.row, message: error.message }] }) }
  }
  for (const row of rows) insert(store, { ...row, allow_internal: allowInternal }, 'csv_import', actor)
  return { imported: rows.length, status: 'pending' }
}

export function changeReviewed(store, id, action, input = {}, actor = 'management-admin') {
  const state = ensureReviewedState(store)
  const entry = state.entries.find((item) => item.id === id)
  if (!entry) throw Object.assign(new Error('reviewed classification not found'), { statusCode: 404 })
  const previous = entry.status
  if (action === 'edit') {
    if (previous !== 'pending') throw new Error('only pending entries can be edited')
    entry.categories = canonicalReviewedCategories(input.categories)
    entry.comment = normalizeReviewedComment(input.comment)
  } else if (action === 'approve') {
    if (previous !== 'pending') throw new Error('only pending entries can be approved')
    entry.status = 'approved'
  } else if (action === 'reject') {
    if (previous !== 'pending') throw new Error('only pending entries can be rejected')
    entry.status = 'rejected'
  } else if (action === 'revoke') {
    if (previous !== 'approved') throw new Error('only approved entries can be revoked')
    entry.status = 'revoked'
  } else throw new Error('invalid review action')
  if (['approve', 'revoke'].includes(action)) {
    if (state.revision >= Number.MAX_SAFE_INTEGER) throw new Error('reviewed classification revision space exhausted')
    state.revision += 1
    entry.revision = state.revision
    state.updated_at = now()
  }
  entry.updated_at = now()
  audit(state, entry, action === 'approve' ? 'approved' : action === 'revoke' ? 'revoked' : action === 'reject' ? 'rejected' : 'edited', actor, previous, entry.status)
  return clone(entry)
}

export function reviewedSnapshot(store) {
  const state = ensureReviewedState(store)
  return {
    revision: state.revision,
    entries: state.entries.filter((entry) => entry.status === 'approved').map((entry) => ({ host: entry.host, categories: [...entry.categories] })).sort((left, right) => left.host.localeCompare(right.host)),
  }
}

export function getReviewedPolicyMetadata(store) {
  const state = ensureReviewedState(store)
  return { revision: state.revision, updated_at: state.updated_at }
}

export function recordReviewedPublication(store, status, errorClass = '', publishedRevision = ensureReviewedState(store).revision) {
  const state = ensureReviewedState(store)
  state.publication = { published_revision: status === 'published' ? publishedRevision : state.publication.published_revision, status, error_class: errorClass.slice(0, 64), updated_at: now() }
  return clone(state.publication)
}

export function reviewedList(store) {
  return clone(ensureReviewedState(store))
}
```

- [ ] **Step 3: Run lifecycle and prior URL tests**

```bash
node --test server/reviewed_url_classifications.test.mjs server/reviewed_url_validation.test.mjs server/url_verdict.test.mjs
```

Expected: all pass, including atomic no-partial-import assertions and no raw query persistence.

- [ ] **Step 4: Commit Task 2**

```bash
git add management/server/reviewed_url_classifications.mjs management/server/reviewed_url_classifications.test.mjs
git commit -m "feat: add reviewed URL classification lifecycle"
```

---

### Task 3: Revisioned Reviewed Source in the Go Provider

**Files:**
- Create: `agent/themis/urlfeed/reviewed.go`
- Modify: `agent/themis/urlfeed/store.go`, `agent/themis/urlfeed/server.go`
- Test: `agent/themis/urlfeed/reviewed_test.go`, existing `store_test.go`

**Interfaces:**
- `ReviewedEntry { Host string; Categories []string }`
- `ReviewedSnapshot { Revision uint64; Entries []ReviewedEntry }`
- `(*Store).ReplaceReviewed(ctx, snapshot) (ReviewedResult, error)`
- `ErrReviewedStaleRevision`, `ErrReviewedRevisionConflict`
- Authenticated `PUT /v1/reviewed`; success returns `{ revision, entry_count, provider_version }`.

- [ ] **Step 1: Write failing provider lifecycle and HTTP tests**

Create `reviewed_test.go`:

```go
// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0
package urlfeed

import (
  "bytes"
  "context"
  "encoding/json"
  "errors"
  "net/http"
  "net/http/httptest"
  "testing"
)

func TestReviewedSourceIsRevisionedAndPreservesFeedEvidence(t *testing.T) {
  store := testStore(t)
  putSource(t, store, "synthetic", map[string]string{"login.example": "phishing"}, nil)
  first := ReviewedSnapshot{Revision: 1, Entries: []ReviewedEntry{{Host: "Example.COM", Categories: []string{"gambling", "gambling"}}, {Host: "login.example", Categories: []string{"business"}}}}
  result, err := store.ReplaceReviewed(context.Background(), first)
  if err != nil || result.Revision != 1 || result.EntryCount != 2 { t.Fatalf("result=%+v err=%v", result, err) }
  if got := categoriesFor(t, store, "https://sub.example.com/"); len(got) != 1 || got[0] != "gambling" { t.Fatalf("reviewed parent match=%v", got) }
  if got := categoriesFor(t, store, "https://login.example/"); len(got) != 2 || got[0] != "business" || got[1] != "phishing" { t.Fatalf("feed evidence was erased=%v", got) }
  if _, err := store.ReplaceReviewed(context.Background(), first); err != nil { t.Fatalf("identical retry was not idempotent: %v", err) }
  changed := first
  changed.Entries = []ReviewedEntry{{Host: "other.example", Categories: []string{"news"}}}
  if _, err := store.ReplaceReviewed(context.Background(), changed); !errors.Is(err, ErrReviewedRevisionConflict) { t.Fatalf("same-revision conflict=%v", err) }
  if _, err := store.ReplaceReviewed(context.Background(), ReviewedSnapshot{Revision: 0}); !errors.Is(err, ErrReviewedStaleRevision) { t.Fatalf("stale revision=%v", err) }
  if _, err := store.ReplaceReviewed(context.Background(), ReviewedSnapshot{Revision: 2, Entries: []ReviewedEntry{{Host: "127.0.0.1", Categories: []string{"business"}}}}); err == nil { t.Fatal("IP-literal reviewed host was accepted") }
  empty, err := store.ReplaceReviewed(context.Background(), ReviewedSnapshot{Revision: 2, Entries: nil})
  if err != nil || empty.EntryCount != 0 { t.Fatalf("empty revoke=%+v err=%v", empty, err) }
  if got := categoriesFor(t, store, "https://sub.example.com/"); got[0] != "unknown" { t.Fatalf("reviewed entries survived empty snapshot=%v", got) }
  if got := categoriesFor(t, store, "https://login.example/"); len(got) != 1 || got[0] != "phishing" { t.Fatalf("feed was removed on revoke=%v", got) }
}

func TestAuthenticatedReviewedHTTPBoundary(t *testing.T) {
  store := testStore(t)
  handler, err := NewHandler(store, "test-provider-token")
  if err != nil { t.Fatal(err) }
  server := httptest.NewServer(handler)
  defer server.Close()
  payload := []byte(`{"revision":1,"entries":[{"host":"bet.hkjc.com","categories":["gambling"]}]}`)
  request, _ := http.NewRequest(http.MethodPut, server.URL+"/v1/reviewed", bytes.NewReader(payload))
  request.Header.Set("Authorization", "Bearer test-provider-token")
  request.Header.Set("Content-Type", "application/json")
  response, err := server.Client().Do(request)
  if err != nil { t.Fatal(err) }
  defer response.Body.Close()
  var result map[string]any
  if err := json.NewDecoder(response.Body).Decode(&result); err != nil { t.Fatal(err) }
  if response.StatusCode != http.StatusOK || result["entry_count"] != float64(1) { t.Fatalf("status=%d result=%v", response.StatusCode, result) }
  if got := categoriesFor(t, store, "https://bet.hkjc.com/"); got[0] != "gambling" { t.Fatalf("HTTP snapshot categories=%v", got) }
  unauthenticated, _ := http.NewRequest(http.MethodPut, server.URL+"/v1/reviewed", bytes.NewReader(payload))
  rejected, err := server.Client().Do(unauthenticated)
  if err != nil { t.Fatal(err) }
  rejected.Body.Close()
  if rejected.StatusCode != http.StatusUnauthorized { t.Fatalf("unauthenticated status=%d", rejected.StatusCode) }
}
```

Run from `agent`:

```bash
go test ./themis/urlfeed -run 'Reviewed' -count=1
```

Expected: compilation failure because reviewed types/methods do not exist.

- [ ] **Step 2: Preserve existing feed replacement semantics while allowing empty reviewed snapshots**

In `store.go`, add `sync` to imports and `reviewedMu sync.Mutex` to `Store`.

Keep the public feed method as:

```go
func (s *Store) ReplaceSource(ctx context.Context, update SourceUpdate) error {
  return s.replaceSource(ctx, update, false)
}
```

Rename the existing implementation to `replaceSource(ctx, update, allowEmpty bool)` and change only its empty-source guard to:

```go
if !allowEmpty && inserter.entryCount == 0 {
  return fmt.Errorf("source produced no entries; existing data was preserved")
}
```

Every other transaction, deletion, insertion, source-status, and commit statement remains unchanged. Existing `TestFailedOrEmptyReplacementPreservesWorkingData` must continue to pass.

- [ ] **Step 3: Implement revisioned reviewed snapshots**

Create `reviewed.go`:

```go
// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0
package urlfeed

import (
  "context"
  "crypto/sha256"
  "database/sql"
  "encoding/hex"
  "encoding/json"
  "errors"
  "fmt"
  "net"
  "sort"
  "strconv"
  "strings"

  "github.com/Prismaedge/Themis/agent/themis"
)

const reviewedSourceName = "themis-reviewed"
var ErrReviewedStaleRevision = errors.New("stale reviewed classification revision")
var ErrReviewedRevisionConflict = errors.New("conflicting reviewed classification revision")

type ReviewedEntry struct { Host string `json:"host"`; Categories []string `json:"categories"` }
type ReviewedSnapshot struct { Revision uint64 `json:"revision"`; Entries []ReviewedEntry `json:"entries"` }
type ReviewedResult struct { Revision uint64 `json:"revision"`; EntryCount int `json:"entry_count"`; ProviderVersion string `json:"provider_version"` }

func normalizedReviewedSnapshot(input ReviewedSnapshot) (ReviewedSnapshot, int, error) {
  if len(input.Entries) > 10000 { return ReviewedSnapshot{}, 0, fmt.Errorf("invalid reviewed entry limit") }
  hosts := make(map[string]bool)
  result := ReviewedSnapshot{Revision: input.Revision, Entries: make([]ReviewedEntry, 0, len(input.Entries))}
  count := 0
  for _, entry := range input.Entries {
    host, err := NormalizeHost(entry.Host)
    if err != nil || net.ParseIP(host) != nil || hosts[host] || len(entry.Categories) < 1 || len(entry.Categories) > 16 { return ReviewedSnapshot{}, 0, fmt.Errorf("invalid or duplicate reviewed host") }
    hosts[host] = true
    seen := make(map[string]bool)
    categories := make([]string, 0, len(entry.Categories))
    for _, value := range entry.Categories {
      category := themis.CanonicalURLCategory(value)
      if category == "unknown" || category == "uncategorized" || !validSourceField(category, 64) { return ReviewedSnapshot{}, 0, fmt.Errorf("invalid reviewed category") }
      if !seen[category] { seen[category] = true; categories = append(categories, category); count++ }
    }
    sort.Strings(categories)
    result.Entries = append(result.Entries, ReviewedEntry{Host: host, Categories: categories})
  }
  sort.Slice(result.Entries, func(i, j int) bool { return result.Entries[i].Host < result.Entries[j].Host })
  return result, count, nil
}

func reviewedVersion(snapshot ReviewedSnapshot) (string, error) {
  encoded, err := json.Marshal(snapshot.Entries)
  if err != nil { return "", err }
  digest := sha256.Sum256(encoded)
  return strconv.FormatUint(snapshot.Revision, 10) + ":" + hex.EncodeToString(digest[:])[:16], nil
}

func currentReviewedVersion(ctx context.Context, store *Store) (uint64, string, error) {
  var version string
  err := store.db.QueryRowContext(ctx, `SELECT version FROM sources WHERE name=?`, reviewedSourceName).Scan(&version)
  if errors.Is(err, sql.ErrNoRows) { return 0, "", nil }
  if err != nil { return 0, "", err }
  parts := strings.SplitN(version, ":", 2)
  revision, parseErr := strconv.ParseUint(parts[0], 10, 64)
  if parseErr != nil { return 0, version, nil }
  return revision, version, nil
}

func (s *Store) ReplaceReviewed(ctx context.Context, input ReviewedSnapshot) (ReviewedResult, error) {
  if input.Revision == 0 { return ReviewedResult{}, ErrReviewedStaleRevision }
  snapshot, count, err := normalizedReviewedSnapshot(input)
  if err != nil { return ReviewedResult{}, err }
  version, err := reviewedVersion(snapshot)
  if err != nil { return ReviewedResult{}, err }
  s.reviewedMu.Lock()
  defer s.reviewedMu.Unlock()
  currentRevision, currentVersion, err := currentReviewedVersion(ctx, s)
  if err != nil { return ReviewedResult{}, err }
  if snapshot.Revision < currentRevision { return ReviewedResult{}, ErrReviewedStaleRevision }
  if snapshot.Revision == currentRevision {
    if currentVersion != version { return ReviewedResult{}, ErrReviewedRevisionConflict }
  } else {
    snapshotCopy := snapshot
    err = s.replaceSource(ctx, SourceUpdate{Name: reviewedSourceName, Version: version, License: "Organization-reviewed classifications", Write: func(ctx context.Context, inserter *Inserter) error {
      for _, entry := range snapshotCopy.Entries {
        for _, category := range entry.Categories { if err := inserter.AddCategory(ctx, entry.Host, category); err != nil { return err } }
      }
      return nil
    }}, true)
    if err != nil { return ReviewedResult{}, err }
  }
  providerVersion, err := s.providerVersion(ctx)
  if err != nil { return ReviewedResult{}, err }
  return ReviewedResult{Revision: snapshot.Revision, EntryCount: count, ProviderVersion: providerVersion}, nil
}
```

- [ ] **Step 4: Add the authenticated provider endpoint**

In `server.go`, add this route inside `NewHandler` after the verdict route:

```go
mux.HandleFunc("PUT /v1/reviewed", func(w http.ResponseWriter, request *http.Request) {
  if !authorizedToken(request, token) { writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"}); return }
  defer request.Body.Close()
  var input ReviewedSnapshot
  decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 8<<20))
  decoder.DisallowUnknownFields()
  if err := decoder.Decode(&input); err != nil { writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid reviewed snapshot"}); return }
  var trailing any
  if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) { writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiple JSON values are not accepted"}); return }
  result, err := store.ReplaceReviewed(request.Context(), input)
  if errors.Is(err, ErrReviewedStaleRevision) || errors.Is(err, ErrReviewedRevisionConflict) { writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()}); return }
  if err != nil { writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reviewed snapshot validation failed"}); return }
  writeJSON(w, http.StatusOK, result)
})
```

- [ ] **Step 5: Run focused and complete provider tests**

Run from `agent` with Go 1.26:

```bash
gofmt -w themis/urlfeed/reviewed.go themis/urlfeed/store.go themis/urlfeed/server.go themis/urlfeed/reviewed_test.go
go test ./themis/urlfeed -count=1
go test ./cmd/themis-url-verdict -count=1
```

Expected: all pass, including empty-revoke, idempotency, stale/conflict, parent-domain, feed-union, authentication, and old empty-feed preservation tests.

- [ ] **Step 6: Commit Task 3**

```bash
git add agent/themis/urlfeed/reviewed.go agent/themis/urlfeed/reviewed_test.go agent/themis/urlfeed/store.go agent/themis/urlfeed/server.go
git commit -m "feat: publish revisioned reviewed URL verdicts"
```

---

### Task 4: Management Publication Queue and Administrative Routes

**Files:**
- Modify: `management/server/url_verdict.mjs`, `management/server/index.mjs`
- Create: `management/server/reviewed_url_publisher.mjs`, `management/server/reviewed_url_routes.mjs`
- Test: `management/server/reviewed_url_publisher.test.mjs`, `management/server/reviewed_url_routes.test.mjs`, `management/server/url_verdict.test.mjs`

**Interfaces:**
- `publishReviewedVerdicts(store, snapshot, env, fetcher) -> provider result`
- `new ReviewedUrlPublisher({ env, fetcher }).publish(store, persist)` and `.start(store, persist)`
- `handleReviewedURLRequest(req, res, url, context) -> boolean`
- Routes are administrative only; they are not added to `endpointRoute()`.

- [ ] **Step 1: Add failing publisher tests**

Create `reviewed_url_publisher.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { ReviewedUrlPublisher } from './reviewed_url_publisher.mjs'
import { changeReviewed, reviewedList, submitReviewed } from './reviewed_url_classifications.mjs'

function approvedStore() {
  const store = { url_verdict_settings: { relay_enabled: true, provider_url: 'http://127.0.0.1:8790' } }
  const entry = submitReviewed(store, { url: 'https://bet.hkjc.com/', categories: ['gambling'] })
  changeReviewed(store, entry.id, 'approve')
  return store
}

test('publisher sends authenticated snapshots and persists publication state', async () => {
  const store = approvedStore(), calls = []
  const publisher = new ReviewedUrlPublisher({ env: { THEMIS_URL_VERDICT_TOKEN: 'provider-test-token' }, fetcher: async (url, options) => {
    calls.push({ url, options })
    return { status: 200, text: async () => JSON.stringify({ revision: 1, entry_count: 1, provider_version: 'v1' }) }
  } })
  let persists = 0
  await publisher.publish(store, async () => { persists++ })
  assert.equal(calls[0].url, 'http://127.0.0.1:8790/v1/reviewed')
  assert.equal(calls[0].options.method, 'PUT')
  assert.equal(JSON.parse(calls[0].options.body).entries[0].host, 'bet.hkjc.com')
  assert.equal(reviewedList(store).publication.status, 'published')
  assert.equal(reviewedList(store).publication.published_revision, 1)
  assert.equal(persists, 1)
})

test('provider failure retains approved data and start reconciles without crashing', async () => {
  const store = approvedStore()
  const publisher = new ReviewedUrlPublisher({ env: { THEMIS_URL_VERDICT_TOKEN: 'provider-test-token' }, fetcher: async () => { throw new Error('network down') } })
  await assert.rejects(() => publisher.publish(store, async () => {}), /unavailable/)
  assert.equal(reviewedList(store).entries[0].status, 'approved')
  assert.equal(reviewedList(store).publication.status, 'failed')
  await publisher.start(store, async () => {})
  assert.equal(reviewedList(store).publication.status, 'failed')
})
```

Add to `url_verdict.test.mjs` a test asserting `publishReviewedVerdicts` uses `/v1/reviewed`, `PUT`, the provider bearer token, and rejects a response whose `revision` differs from the snapshot.

Run the tests; expect missing exports/modules.

- [ ] **Step 2: Add the provider publication call**

In `url_verdict.mjs`, export:

```js
export async function publishReviewedVerdicts(store, snapshot, env = process.env, fetcher = fetch) {
  const settings = getURLVerdictSettings(store)
  if (!settings.relay_enabled) throw failure('URL verdict relay is disabled')
  const result = await providerRequest(settings, { path: '/v1/reviewed', method: 'PUT', input: snapshot, maximum: 4096 }, env, fetcher)
  if (!Number.isInteger(result.revision) || result.revision !== snapshot.revision || !Number.isInteger(result.entry_count) || typeof result.provider_version !== 'string') throw failure('provider returned an invalid reviewed publication result')
  return result
}
```

- [ ] **Step 3: Implement the serialized publisher**

Create `reviewed_url_publisher.mjs`:

```js
import { getReviewedPolicyMetadata, recordReviewedPublication, reviewedSnapshot } from './reviewed_url_classifications.mjs'
import { publishReviewedVerdicts } from './url_verdict.mjs'

export class ReviewedUrlPublisher {
  constructor({ env = process.env, fetcher = fetch } = {}) {
    this.env = env
    this.fetcher = fetcher
    this.queue = Promise.resolve()
  }

  publish(store, persist) {
    const operation = this.queue.then(async () => {
      const snapshot = reviewedSnapshot(store)
      if (snapshot.revision === 0) return { revision: 0, entry_count: 0, provider_version: '' }
      try {
        const result = await publishReviewedVerdicts(store, snapshot, this.env, this.fetcher)
        recordReviewedPublication(store, 'published', '', snapshot.revision)
        await persist(store)
        return result
      } catch (error) {
        recordReviewedPublication(store, 'failed', Number.isInteger(error.statusCode) ? `http_${error.statusCode}` : 'unavailable')
        await persist(store)
        throw error
      }
    })
    this.queue = operation.catch(() => undefined)
    return operation
  }

  async start(store, persist) {
    if (getReviewedPolicyMetadata(store).revision === 0) return
    try { await this.publish(store, persist) } catch { /* recorded failed publication; Management remains available */ }
  }
}
```

The queue evaluates `reviewedSnapshot(store)` when each operation runs, so a queued operation publishes the latest approved state and cannot reorder an older snapshot after a newer one.

- [ ] **Step 4: Implement the administrative route handler**

Create `reviewed_url_routes.mjs`:

```js
import { changeReviewed, importReviewed, reviewedList, reviewedSnapshot, submitReviewed } from './reviewed_url_classifications.mjs'

const actor = 'management-admin'

export async function handleReviewedURLRequest(req, res, url, context) {
  const pathname = url.pathname
  if (!pathname.startsWith('/api/reviewed-url-classifications')) return false
  const { store, persist, publisher, body, json } = context
  try {
    if (req.method === 'GET' && pathname === '/api/reviewed-url-classifications') {
      const { audit, ...summary } = reviewedList(store)
      json(res, 200, summary); return true
    }
    if (req.method === 'GET' && pathname === '/api/reviewed-url-classifications/audit') {
      json(res, 200, { audit: reviewedList(store).audit.slice(-500).reverse() }); return true
    }
    if (req.method === 'POST' && pathname === '/api/reviewed-url-classifications') {
      const entry = submitReviewed(store, await body(), actor)
      await persist(store); json(res, 201, entry); return true
    }
    if (req.method === 'POST' && pathname === '/api/reviewed-url-classifications/import') {
      const input = await body(2200000)
      const result = importReviewed(store, input.content, actor, input.allow_internal === true)
      await persist(store); json(res, 201, result); return true
    }
    if (req.method === 'POST' && pathname === '/api/reviewed-url-classifications/reconcile') {
      json(res, 200, await publisher.publish(store, persist)); return true
    }
    const match = pathname.match(/^\/api\/reviewed-url-classifications\/(rv-[0-9a-f-]+)$/)
    if (req.method === 'PATCH' && match) {
      const input = await body()
      const before = reviewedSnapshot(store).revision
      const entry = changeReviewed(store, match[1], input.action, input, actor)
      await persist(store)
      if (reviewedSnapshot(store).revision !== before) await publisher.publish(store, persist)
      json(res, 200, entry); return true
    }
    json(res, 404, { error: 'reviewed classification route not found' })
  } catch (error) {
    json(res, error.statusCode || (error.message === 'request too large' ? 413 : 400), { error: error.message, ...(error.row_errors ? { row_errors: error.row_errors } : {}) })
  }
  return true
}
```

- [ ] **Step 5: Wire body limits, routes, and startup reconciliation**

Change the index body helpers to accept an optional bound while preserving every existing caller:

```js
async function rawBody(req, maximum = 1_048_576) {
  if (req.themisRawBody !== undefined) return req.themisRawBody
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > maximum) throw new Error('request too large')
    chunks.push(chunk)
  }
  req.themisRawBody = Buffer.concat(chunks)
  return req.themisRawBody
}

async function body(req, maximum = 1_048_576) {
  if (req.themisBody !== undefined) return req.themisBody
  const raw = await rawBody(req, maximum)
  req.themisBody = JSON.parse(raw.toString('utf8') || '{}')
  return req.themisBody
}
```

Add imports:

```js
import { ReviewedUrlPublisher } from './reviewed_url_publisher.mjs'
import { handleReviewedURLRequest } from './reviewed_url_routes.mjs'
```

Add `let reviewedPublisher` beside `semanticBroker`. Inside the authenticated Management request handling, before static/download handling:

```js
if (await handleReviewedURLRequest(req, res, url, { store, persist, publisher: reviewedPublisher, body: (maximum) => body(req, maximum), json })) return
```

Initialize after `semanticBroker.start()`:

```js
reviewedPublisher = new ReviewedUrlPublisher()
await reviewedPublisher.start(cachedStore, persist)
```

Do not add these routes to `endpointRoute()` and do not let startup publication failure terminate Management.

- [ ] **Step 6: Add route tests and run Management gates**

Create `reviewed_url_routes.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { handleReviewedURLRequest } from './reviewed_url_routes.mjs'
import { reviewedList, reviewedSnapshot } from './reviewed_url_classifications.mjs'

function fixture(publish) {
  const store = {}, published = []
  let persists = 0
  const publisher = { publish: publish || (async (current) => {
    const snapshot = reviewedSnapshot(current); published.push(snapshot)
    return { revision: snapshot.revision, entry_count: snapshot.entries.length, provider_version: 'test' }
  }) }
  return { store, published, publisher, persist: async () => { persists++ }, persists: () => persists }
}

async function call(context, method, pathname, input) {
  let result
  const handled = await handleReviewedURLRequest({ method }, {}, new URL(pathname, 'http://management'), {
    store: context.store, persist: context.persist, publisher: context.publisher,
    body: async () => input,
    json: (_res, status, payload) => { result = { status, payload } },
  })
  assert.equal(handled, true)
  return result
}

test('manual review publishes only approval and list/audit retain their boundaries', async () => {
  const context = fixture()
  const created = await call(context, 'POST', '/api/reviewed-url-classifications', { url: 'https://bet.hkjc.com/zh/?private=1', categories: ['gambling'], comment: 'HKJC' })
  assert.equal(created.status, 201)
  assert.equal(created.payload.status, 'pending')
  assert.equal(context.published.length, 0)
  const approved = await call(context, 'PATCH', `/api/reviewed-url-classifications/${created.payload.id}`, { action: 'approve' })
  assert.equal(approved.status, 200)
  assert.equal(context.published[0].revision, 1)
  const rejected = await call(context, 'POST', '/api/reviewed-url-classifications', { url: 'https://reject.example/', categories: ['news'] })
  await call(context, 'PATCH', `/api/reviewed-url-classifications/${rejected.payload.id}`, { action: 'reject' })
  assert.equal(context.published.length, 1)
  const list = await call(context, 'GET', '/api/reviewed-url-classifications')
  assert.equal(Object.hasOwn(list.payload, 'audit'), false)
  const audit = await call(context, 'GET', '/api/reviewed-url-classifications/audit')
  assert.equal(audit.payload.audit[0].action, 'rejected')
  assert.ok(audit.payload.audit.every((item) => item.actor === 'management-admin'))
  assert.ok(context.persists() >= 4)
})

test('invalid import returns row errors without partial entries', async () => {
  const context = fixture()
  const response = await call(context, 'POST', '/api/reviewed-url-classifications/import', { content: 'url,categories,comment\nhttps://one.example/,news,One\nhttps://bad.example/,not-a-label,Bad' })
  assert.equal(response.status, 400)
  assert.equal(response.payload.row_errors[0].row, 3)
  assert.equal(reviewedList(context.store).entries.length, 0)
})

test('provider failure is surfaced after approved state is persisted', async () => {
  const context = fixture(async () => { throw Object.assign(new Error('URL verdict provider is unavailable'), { statusCode: 503 }) })
  const created = await call(context, 'POST', '/api/reviewed-url-classifications', { url: 'https://recovery.example/', categories: ['business'] })
  const response = await call(context, 'PATCH', `/api/reviewed-url-classifications/${created.payload.id}`, { action: 'approve' })
  assert.equal(response.status, 503)
  assert.equal(reviewedList(context.store).entries[0].status, 'approved')
  assert.ok(context.persists() >= 2)
})
```

The index source check for these routes must also confirm that `/api/reviewed-url-classifications` is absent from the `endpointRoute()` allowlist.

Run from `management`:

```bash
node --test server/reviewed_url_publisher.test.mjs server/reviewed_url_routes.test.mjs server/reviewed_url_classifications.test.mjs server/url_verdict.test.mjs server/url_verdict_routes.test.mjs
npm run lint
npm run build
```

Expected: all pass; the existing SIC relay test still proves destination URLs are not persisted by ordinary lookups.

- [ ] **Step 7: Commit Task 4**

```bash
git add management/server/url_verdict.mjs management/server/index.mjs management/server/reviewed_url_publisher.mjs management/server/reviewed_url_routes.mjs management/server/reviewed_url_publisher.test.mjs management/server/reviewed_url_routes.test.mjs management/server/url_verdict.test.mjs
git commit -m "feat: publish reviewed URL classifications from Management"
```

---

### Task 5: Signed Reviewed Revision and Endpoint Cache Invalidation

**Files:**
- Modify: `management/server/index.mjs`, `management/server/browser_sensor_signing.test.mjs`
- Modify: `agent/cmd/themis/policy.go`, `agent/cmd/themis/policy_sync_test.go`
- Modify: `agent/themis/browser_snapshot.go`, `agent/themis/url_verdict.go`, `agent/themis/url_verdict_test.go`

**Interfaces:**
- Signed top-level `url_verdict_revision: uint64`, `url_verdict_revision_payload`, and `url_verdict_revision_signature`; the signed policy version advances on approval/revoke while `browser_sensor` remains unchanged.
- `themis.BrowserPolicy.URLVerdictRevision uint64`
- `(*urlVerdictCache).setRevision(revision uint64)` clears all entries only when `revision > c.revision && revision > 0`.

- [ ] **Step 1: Add failing signed-policy and cache tests**

Extend the existing test in `browser_sensor_signing.test.mjs` by replacing its initial `store.json` write with:

```js
await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
  version: 1, events: [], policies: [], endpoints: [],
  reviewed_url_classifications: {
    revision: 7,
    updated_at: '2099-01-01T00:00:00.000Z',
    entries: [{ id: 'rv-signing-fixture', host: 'bet.hkjc.com', url_scope: 'host', categories: ['gambling'], comment: '', source: 'manual', status: 'approved', created_at: '2026-12-24T00:00:00.000Z', updated_at: '2026-12-24T00:00:00.000Z', revision: 7 }],
    audit: [],
    publication: { published_revision: 0, status: 'never', error_class: '', updated_at: '' },
  },
}))
```

Add these assertions to the existing signed-manifest checks:

```js
assert.equal(manifest.url_verdict_revision, 7)
assert.equal(manifest.url_verdict_revision_payload, `${manifest.version}\n7`)
assert.equal(Buffer.from(manifest.url_verdict_revision_signature, 'base64').length, 64)
assert.equal(Object.hasOwn(manifest.browser_sensor, 'url_verdict_revision'), false)
assert.equal(manifest.version, '2099-01-01T00:00:00.000Z')
```

The disabled relay makes startup publication fail safely without changing the reviewed revision, which also exercises the non-crashing startup requirement.
```

Add to `url_verdict_test.go`:

```go
func TestReviewedRevisionInvalidatesFreshAndPersistedVerdicts(t *testing.T) {
  categories := []string{"unknown"}
  calls := 0
  provider := urlVerdictProviderFunc(func(_ context.Context, _ string) (URLVerdict, error) {
    calls++
    return URLVerdict{Provider: "themis-open-verdict", ProviderVersion: "v1", Categories: append([]string(nil), categories...), Confidence: 0, ExpiresAt: time.Now().Add(15 * time.Minute)}, nil
  })
  file := filepath.Join(t.TempDir(), "cache.json")
  cache, err := newPersistentURLVerdictCache(provider, file)
  if err != nil { t.Fatal(err) }
  if _, err := cache.lookup(context.Background(), "https://bet.hkjc.com/"); err != nil { t.Fatal(err) }
  cache.setRevision(1)
  categories = []string{"gambling"}
  verdict, err := cache.lookup(context.Background(), "https://bet.hkjc.com/")
  if err != nil || verdict.Categories[0] != "gambling" || calls != 2 { t.Fatalf("revision refresh=%+v calls=%d err=%v", verdict, calls, err) }
  cache.setRevision(1)
  if _, err := cache.lookup(context.Background(), "https://bet.hkjc.com/"); err != nil || calls != 2 { t.Fatalf("same revision cleared cache: calls=%d err=%v", calls, err) }

  restarted, err := newPersistentURLVerdictCache(provider, file)
  if err != nil { t.Fatal(err) }
  restarted.setRevision(1)
  if _, err := restarted.lookup(context.Background(), "https://bet.hkjc.com/"); err != nil || calls != 3 { t.Fatalf("restart did not invalidate persisted entries: calls=%d err=%v", calls, err) }
}
```

Add `path/filepath` to the existing Go test imports. The test uses the existing `urlVerdictProviderFunc` adapter declared at the top of `url_verdict_test.go`; do not add another adapter.

Run the Node and Go tests and confirm the new assertions fail before implementation.

- [ ] **Step 2: Sign the revision and advance policy version**

In `index.mjs`, import `getReviewedPolicyMetadata` and add a standalone helper:

```js
function signedReviewedVerdictManifest(store, version) {
  const reviewed = getReviewedPolicyMetadata(store)
  const payload = `${version}\n${reviewed.revision}`
  return {
    url_verdict_revision: reviewed.revision,
    url_verdict_revision_payload: payload,
    url_verdict_revision_signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
  }
}
```

Add `...signedReviewedVerdictManifest(store, version)` to the `signedPolicyManifest` return object. Add `getReviewedPolicyMetadata(store)` to the array used to derive `version`, alongside browser sensor, semantic, and URL verdict settings. Its `updated_at` changes only on approval/revoke, so pending imports do not force endpoint policy sync. Do not add revision fields to `signedBrowserSensorManifest` or its signed value.

- [ ] **Step 3: Propagate the revision through agent policy**

Add to `agent/cmd/themis/policy.go` `signedPolicyManifest`:

```go
URLVerdictRevision          uint64 `json:"url_verdict_revision,omitempty"`
URLVerdictRevisionPayload   string `json:"url_verdict_revision_payload,omitempty"`
URLVerdictRevisionSignature string `json:"url_verdict_revision_signature,omitempty"`
```

Add this verifier:

```go
func reviewedRevisionFromManifest(manifest signedPolicyManifest, publicKey ed25519.PublicKey) (uint64, error) {
  if manifest.URLVerdictRevisionPayload == "" && manifest.URLVerdictRevisionSignature == "" && manifest.URLVerdictRevision == 0 { return 0, nil }
  expected := fmt.Sprintf("%s\n%d", manifest.Version, manifest.URLVerdictRevision)
  if manifest.URLVerdictRevisionPayload != expected { return 0, fmt.Errorf("signed URL verdict revision payload mismatch") }
  signature, err := base64.StdEncoding.DecodeString(manifest.URLVerdictRevisionSignature)
  if err != nil { return 0, err }
  if !ed25519.Verify(publicKey, []byte(manifest.URLVerdictRevisionPayload), signature) { return 0, fmt.Errorf("signed URL verdict revision verification failed") }
  return manifest.URLVerdictRevision, nil
}
```

After the existing browser-sensor verification and before `engine.SetBrowserPolicy(browserPolicy)`:

```go
reviewedRevision, err := reviewedRevisionFromManifest(manifest, publicKey)
if err != nil { return err }
browserPolicy.URLVerdictRevision = reviewedRevision
```

Add to `agent/themis/browser_snapshot.go` `BrowserPolicy`:

```go
URLVerdictRevision uint64
```

In both `SetBrowserPolicy` and `SetURLVerdictProvider`, immediately after the existing `cache.setPolicy(...)` call, add:

```go
cache.setRevision(policy.URLVerdictRevision)
```

`SetBrowserPolicy` currently ignores the cache policy error; preserve that existing behavior and call revision invalidation only after the policy call.

- [ ] **Step 4: Implement monotonic cache invalidation**

Add `revision uint64` to `urlVerdictCache` and implement in `url_verdict.go`:

```go
func (c *urlVerdictCache) setRevision(revision uint64) {
  c.mu.Lock()
  defer c.mu.Unlock()
  if revision == 0 || revision <= c.revision { return }
  c.revision = revision
  c.items = make(map[string]cachedURLVerdict)
  if c.disk != nil {
    if err := c.disk.save(c.items); err != nil { log.Printf("URL verdict cache persistence failed") }
  }
}
```

Do not put revision metadata into individual cache keys. This invalidates all existing verdicts once on an approved/revoked revision, including entries that may contain a revoked reviewed label. On process restart, the in-memory revision starts at zero and the first signed nonzero revision clears persisted entries once, which is deliberate safe behavior.

- [ ] **Step 5: Verify signed application and compatibility**

In `TestSignedURLVerdictRelayAndCachePolicy`, immediately after the existing browser-sensor signature assignment, add:

```go
manifest.URLVerdictRevision = 7
manifest.URLVerdictRevisionPayload = fmt.Sprintf("%s\n%d", manifest.Version, manifest.URLVerdictRevision)
manifest.URLVerdictRevisionSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.URLVerdictRevisionPayload)))
```

Add `fmt` to the test imports and extend the final cache-policy assertion:

```go
if policy.URLVerdictCacheDays != 7 || policy.URLVerdictAllowStale || policy.URLVerdictRevision != 7 { t.Fatalf("cache policy=%+v", policy) }
```

Add a focused verifier test using a generated Ed25519 pair: sign `v1\n7`, require `reviewedRevisionFromManifest` returns 7, then change the payload to `v1\n8` without resigning and require `signed URL verdict revision verification failed`. Existing sync tests with all three fields absent must continue to pass, proving legacy-manifest compatibility. Also verify that the old `BrowserSensorPayload` reconstruction test passes unchanged with the new top-level fields present.

Run from `management`:

```bash
node --test server/browser_sensor_signing.test.mjs server/reviewed_url_publisher.test.mjs server/reviewed_url_routes.test.mjs
```

Run from `agent` with the repository Go environment:

```bash
gofmt -w cmd/themis/policy.go cmd/themis/policy_sync_test.go themis/browser_snapshot.go themis/url_verdict.go themis/url_verdict_test.go
go test -count=1 ./internal/browserproto ./themis ./themis/urlfeed ./cmd/themis ./cmd/themis-url-verdict
```

Expected: all five Go packages and all focused Management tests pass.

- [ ] **Step 6: Commit Task 5**

```bash
git add management/server/index.mjs management/server/browser_sensor_signing.test.mjs agent/cmd/themis/policy.go agent/cmd/themis/policy_sync_test.go agent/themis/browser_snapshot.go agent/themis/url_verdict.go agent/themis/url_verdict_test.go
git commit -m "feat: invalidate endpoint verdict caches by reviewed revision"
```

---

### Task 6: Reviewed URL Management Console

**Files:**
- Modify: `management/src/types.ts`, `management/src/api.ts`, `management/src/Settings.tsx`, `management/src/UrlCategorySelect.tsx`
- Create: `management/src/ReviewedUrlClassifications.tsx`
- Test: `management/tests/reviewed-url-console-ui.test.mjs`, existing URL category UI tests

**Interfaces:**
- `ReviewedUrlEntry`, `ReviewedUrlList`, `ReviewedUrlAudit`, and `ReviewedUrlPublication` TypeScript contracts mirror the server.
- The component fetches its own data; no `App.tsx` or bootstrap changes are required.
- Add it directly below `<UrlVerdictSettings .../>` in General Settings.

- [ ] **Step 1: Add API contracts**

Add to `types.ts`:

```ts
export type ReviewedUrlStatus = 'pending' | 'approved' | 'rejected' | 'revoked'
export interface ReviewedUrlEntry { id: string; host: string; url_scope: 'host'; categories: string[]; comment: string; source: 'manual' | 'csv_import'; status: ReviewedUrlStatus; created_at: string; updated_at: string; revision: number }
export interface ReviewedUrlPublication { published_revision: number; status: 'never' | 'published' | 'failed'; error_class: string; updated_at: string }
export interface ReviewedUrlList { revision: number; updated_at: string; entries: ReviewedUrlEntry[]; publication: ReviewedUrlPublication }
export interface ReviewedUrlAudit { id: string; entry_id: string; host: string; action: string; actor: string; from_status: string; to_status: string; revision: number; occurred_at: string }
```

Add these API methods and imports:

```ts
reviewedUrls: () => request<ReviewedUrlList>('/api/reviewed-url-classifications'),
createReviewedUrl: (input: { url: string; categories: string[]; comment: string; allow_internal?: boolean }) => request<ReviewedUrlEntry>('/api/reviewed-url-classifications', { method: 'POST', body: JSON.stringify(input) }),
importReviewedUrls: (content: string, allow_internal = false) => request<{ imported: number; status: 'pending' }>('/api/reviewed-url-classifications/import', { method: 'POST', body: JSON.stringify({ content, allow_internal }) }),
updateReviewedUrl: (id: string, input: { action: 'edit' | 'approve' | 'reject' | 'revoke'; categories?: string[]; comment?: string }) => request<ReviewedUrlEntry>(`/api/reviewed-url-classifications/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(input) }),
reconcileReviewedUrls: () => request<{ revision: number; entry_count: number; provider_version: string }>('/api/reviewed-url-classifications/reconcile', { method: 'POST', body: '{}' }),
reviewedUrlAudit: () => request<{ audit: ReviewedUrlAudit[] }>('/api/reviewed-url-classifications/audit'),
```

In `request<T>`, preserve structured error details for CSV row errors:

```ts
const failure = new Error(body.error || `HTTP ${response.status}`) as Error & { details?: unknown }
failure.details = body
throw failure
```

- [ ] **Step 2: Implement the console component**

Extend `UrlCategorySelect` without changing existing callers. Replace its signature and `items` derivation with:

```tsx
export function UrlCategorySelect({ selected, onChange, excludedIds = [] }: { selected: string[]; onChange: (values: string[]) => void; excludedIds?: string[] }) {
  const [query, setQuery] = useState('')
  const items = useMemo(() => {
    const excluded = new Set(excludedIds)
    return categoriesForSelection(selected).filter((item) => !excluded.has(item.id))
  }, [selected, excludedIds])
  // Keep the remainder of the existing component unchanged.
}
```

In `ReviewedUrlClassifications.tsx`, use a module-level constant `const excludedReviewLabels = ['unknown', 'uncategorized']` so the prop is stable, and pass `excludedIds={excludedReviewLabels}`. Existing policy editors omit the prop and retain all labels.

Create `ReviewedUrlClassifications.tsx`:

```tsx
import { useCallback, useEffect, useState } from 'react'
import { RefreshCw, ShieldCheck, Upload } from 'lucide-react'
import { api } from './api'
import type { ReviewedUrlAudit, ReviewedUrlEntry, ReviewedUrlList } from './types'
import { UrlCategorySelect } from './UrlCategorySelect'

const excludedReviewLabels = ['unknown', 'uncategorized']
const empty: ReviewedUrlList = { revision: 0, updated_at: '', entries: [], publication: { published_revision: 0, status: 'never', error_class: '', updated_at: '' } }
const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200'

export function ReviewedUrlClassifications() {
  const [data, setData] = useState<ReviewedUrlList>(empty)
  const [audit, setAudit] = useState<ReviewedUrlAudit[]>([])
  const [editing, setEditing] = useState<ReviewedUrlEntry>()
  const [url, setURL] = useState(''), [categories, setCategories] = useState<string[]>([]), [comment, setComment] = useState('')
  const [allowInternal, setAllowInternal] = useState(false), [filter, setFilter] = useState('all')
  const [fileName, setFileName] = useState(''), [csv, setCSV] = useState('')
  const [pending, setPending] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('')
  const load = useCallback(async () => {
    const [list, history] = await Promise.all([api.reviewedUrls(), api.reviewedUrlAudit()])
    setData(list); setAudit(history.audit)
  }, [])
  useEffect(() => { void load().catch((cause) => setError(cause instanceof Error ? cause.message : 'Unable to load reviewed URLs')) }, [load])
  const reset = () => { setEditing(undefined); setURL(''); setCategories([]); setComment(''); setAllowInternal(false) }
  const run = async (operation: () => Promise<unknown>, message: string) => {
    setPending('action'); setError(''); setNotice('')
    try { await operation(); setNotice(message) }
    catch (cause) {
      const typed = cause as Error & { details?: { row_errors?: { row: number; message: string }[] } }
      setError(`${typed.message}${typed.details?.row_errors?.length ? `: ${typed.details.row_errors.map((item) => `row ${item.row} ${item.message}`).join('; ')}` : ''}`)
    } finally { await load().catch(() => undefined); setPending('') }
  }
  const save = () => void run(async () => {
    if (editing) await api.updateReviewedUrl(editing.id, { action: 'edit', categories, comment })
    else await api.createReviewedUrl({ url, categories, comment, allow_internal: allowInternal })
    reset()
  }, editing ? 'Pending classification updated.' : 'Classification submitted for review.')
  const edit = (entry: ReviewedUrlEntry) => { setEditing(entry); setURL(entry.host); setCategories(entry.categories); setComment(entry.comment) }
  const entries = data.entries.filter((entry) => filter === 'all' || entry.status === filter)
  return <section aria-label="Reviewed URL classifications" className="space-y-5 rounded-xl border border-slate-800 p-5">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><ShieldCheck size={17} className="text-teal-300"/>Reviewed URL classifications</h3><p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">Host-only custom labels require approval before publication. Reviewed categories add evidence; they never suppress UT1 or phishing verdicts.</p></div><button type="button" disabled={pending !== ''} onClick={() => void run(() => api.reconcileReviewedUrls(), 'Current approved snapshot reconciled.')} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-slate-300">Reconcile provider</button></div>
    <div className="grid gap-2 rounded-lg border border-slate-800 p-3 text-xs text-slate-400 sm:grid-cols-3"><span>Revision: {data.revision}</span><span>Published: {data.publication.published_revision}</span><span>Status: {data.publication.status}{data.publication.error_class ? ` · ${data.publication.error_class}` : ''}</span></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {notice && <div role="status" className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-sm text-teal-200">{notice}</div>}
    <div className="space-y-4 rounded-lg border border-slate-800 p-4"><h4 className="text-sm font-medium text-slate-200">{editing ? `Edit pending ${editing.host}` : 'Submit a URL for review'}</h4>
      <label className="block text-xs text-slate-400">Destination URL<input value={url} disabled={Boolean(editing)} onChange={(event) => setURL(event.target.value)} placeholder="https://bet.hkjc.com/" className={inputClass}/></label>
      <UrlCategorySelect selected={categories} onChange={setCategories} excludedIds={excludedReviewLabels}/>
      <label className="block text-xs text-slate-400">Review comment<input value={comment} maxLength={500} onChange={(event) => setComment(event.target.value)} className={inputClass}/></label>
      {!editing && <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={allowInternal} onChange={(event) => setAllowInternal(event.target.checked)} className="size-4 accent-teal-300"/>Allow a single-label internal hostname explicitly</label>}
      <div className="flex gap-2"><button type="button" disabled={pending !== '' || !url || !categories.length} onClick={save} className="min-h-10 rounded-lg bg-teal-300 px-4 text-xs font-semibold text-[#082023] disabled:opacity-40">{editing ? 'Save pending edit' : 'Submit for review'}</button>{editing && <button type="button" onClick={reset} className="min-h-10 rounded-lg border border-slate-700 px-4 text-xs">Cancel edit</button>}</div>
    </div>
    <div className="space-y-3 rounded-lg border border-slate-800 p-4"><h4 className="flex items-center gap-2 text-sm font-medium text-slate-200"><Upload size={15}/>Atomic CSV import</h4><p className="text-xs text-slate-500">url,categories,comment · separate multiple labels with | · all rows become pending or none are imported.</p><input type="file" accept=".csv,text/csv" onChange={async (event) => { const file = event.target.files?.[0]; if (!file) return; if (file.size > 1048576) { setError('CSV import exceeds 1 MiB'); return } setFileName(file.name); setCSV(await file.text()) }} className="text-xs text-slate-300"/><button type="button" disabled={!csv || pending !== ''} onClick={() => void run(async () => { await api.importReviewedUrls(csv, allowInternal); setCSV(''); setFileName('') }, 'CSV rows imported as pending; review before publication.')} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs disabled:opacity-40">Import {fileName || 'CSV'}</button></div>
    <div className="flex items-center justify-between gap-3"><select aria-label="Filter reviewed URL status" value={filter} onChange={(event) => setFilter(event.target.value)} className="min-h-10 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs"><option value="all">All statuses</option>{['pending','approved','rejected','revoked'].map((status) => <option key={status}>{status}</option>)}</select><button type="button" aria-label="Reload reviewed URLs" onClick={() => void load()} className="grid size-10 place-items-center rounded-lg border border-slate-700"><RefreshCw size={15}/></button></div>
    <div className="divide-y divide-slate-800">{entries.map((entry) => <article key={entry.id} className="grid gap-3 py-4 lg:grid-cols-[1fr_auto]"><div><div className="flex flex-wrap items-center gap-2"><span className="font-mono text-sm text-slate-100">{entry.host}</span><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase text-slate-400">{entry.status}</span></div><p className="mt-1 text-xs text-teal-200">{entry.categories.join(', ')}</p><p className="mt-1 text-xs text-slate-500">{entry.source} · revision {entry.revision} · {entry.comment || 'No comment'}</p></div><div className="flex flex-wrap gap-2">{entry.status === 'pending' && <><button type="button" onClick={() => edit(entry)} className="min-h-9 rounded border border-slate-700 px-3 text-xs">Edit</button><button type="button" onClick={() => void run(() => api.updateReviewedUrl(entry.id, { action: 'approve' }), `${entry.host} approved and published.`) } className="min-h-9 rounded bg-teal-300 px-3 text-xs text-[#082023]">Approve</button><button type="button" onClick={() => void run(() => api.updateReviewedUrl(entry.id, { action: 'reject' }), `${entry.host} rejected.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Reject</button></>}{entry.status === 'approved' && <button type="button" onClick={() => void run(() => api.updateReviewedUrl(entry.id, { action: 'revoke' }), `${entry.host} revoked and republished.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Revoke</button>}</div></article>)}{!entries.length && <p className="py-6 text-sm text-slate-500">No reviewed classifications match this filter.</p>}</div>
    <details className="rounded-lg border border-slate-800 p-4"><summary className="cursor-pointer text-sm text-slate-300">Audit history ({audit.length})</summary><div className="mt-3 max-h-80 space-y-2 overflow-y-auto">{audit.map((item) => <p key={item.id} className="text-xs text-slate-500">{item.occurred_at} · {item.actor} · {item.action} · {item.host} · revision {item.revision}</p>)}</div></details>
  </section>
}
```

Add the import and component to `Settings.tsx` immediately after the existing URL verdict settings:

```tsx
import { ReviewedUrlClassifications } from './ReviewedUrlClassifications'
// ...
<UrlVerdictSettings settings={urlVerdictSettings} onUpdate={onUpdateUrlVerdict}/>
<ReviewedUrlClassifications/>
```

- [ ] **Step 3: Add UI contract tests**

Create `reviewed-url-console-ui.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const component = readFileSync(new URL('../src/ReviewedUrlClassifications.tsx', import.meta.url), 'utf8')
const settings = readFileSync(new URL('../src/Settings.tsx', import.meta.url), 'utf8')
const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')

test('reviewed URL console exposes every required review and recovery workflow', () => {
  for (const label of ['Reviewed URL classifications', 'Submit for review', 'Atomic CSV import', 'Filter reviewed URL status', 'Reconcile provider', 'Audit history']) assert.ok(component.includes(label), label)
  for (const action of ['edit', 'approve', 'reject', 'revoke']) assert.ok(component.includes(`action: '${action}'`), action)
  assert.ok(component.includes('Host-only custom labels require approval'))
  assert.ok(component.includes('never suppress UT1 or phishing verdicts'))
  assert.ok(component.includes('row_errors'))
  assert.equal(component.includes('{csv}'), false, 'raw CSV must not be rendered')
})

test('Settings mounts the reviewed console and API routes encode entry identity', () => {
  const verdict = settings.indexOf('<UrlVerdictSettings')
  const reviewed = settings.indexOf('<ReviewedUrlClassifications/>')
  assert.ok(verdict >= 0 && reviewed > verdict)
  assert.ok(api.includes("'/api/reviewed-url-classifications/import'"))
  assert.ok(api.includes('encodeURIComponent(id)'))
  assert.ok(api.includes("'/api/reviewed-url-classifications/audit'"))
  assert.ok(api.includes('failure.details = body'))
})
```

- [ ] **Step 4: Run Management UI gates**

Run from `management`:

```bash
node --test tests/reviewed-url-console-ui.test.mjs tests/url-category-ui.test.mjs
npm run lint
npm run build
```

Expected: all pass with no unused imports/types and no new category selector regressions.

- [ ] **Step 5: Commit Task 6**

```bash
git add management/src/types.ts management/src/api.ts management/src/Settings.tsx management/src/UrlCategorySelect.tsx management/src/ReviewedUrlClassifications.tsx management/tests/reviewed-url-console-ui.test.mjs
git commit -m "feat: manage reviewed URL classifications in console"
```

---

### Task 7: Full Verification and Isolated End-to-End Acceptance

**Files:**
- Create: `.cache/reviewed-url-classification-acceptance/run-e2e.mjs`, `acceptance-results.md`
- Build: isolated provider executable and candidate Docker images only
- Verify: all Management, Browser Sensor, and focused Go suites

**Interfaces:**
- Consumes Tasks 1–6 without changing production configuration.
- Produces an isolated GO/NO-GO record and a merge-ready changeset.

- [ ] **Step 1: Run complete automated gates**

Run from `management`:

```bash
node --test server/*.test.mjs tests/*.test.mjs
npm run lint
npm run build
```

Run from `browser-extension`:

```bash
npm test
npm run build:unpacked
```

Run from `agent` with Go 1.26:

```bash
go test -count=1 ./internal/browserproto ./themis ./themis/urlfeed ./cmd/themis ./cmd/themis-url-verdict
```

Run from repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer/tests/unpacked-browser-package.test.ps1
```

Expected: all pass. No existing Management, Browser Sensor, provider, policy-signing, or installer test is weakened.

- [ ] **Step 2: Build and start only isolated services**

Create `.cache/reviewed-url-classification-acceptance` with fresh Management data and provider database. Build the provider from the candidate source, then start:

```bash
(cd agent && go build -o .cache/themis-url-verdict-reviewed.exe ./cmd/themis-url-verdict)

# Provider: loopback only, token is test-only.
export THEMIS_URL_VERDICT_TOKEN=reviewed-provider-token
./agent/.cache/themis-url-verdict-reviewed.exe --listen 127.0.0.1:18790 --db .cache/reviewed-url-classification-acceptance/provider.db

# Management: separate process and data directory.
export THEMIS_DATA_DIR="$PWD/.cache/reviewed-url-classification-acceptance/management-data"
export THEMIS_MANAGEMENT_PORT=18791 THEMIS_MANAGEMENT_HOST=127.0.0.1
export THEMIS_MANAGEMENT_TOKEN=reviewed-admin-token THEMIS_REQUIRE_SIC=1
export THEMIS_URL_VERDICT_TOKEN=reviewed-provider-token
node management/server/index.mjs
```

PATCH only isolated relay settings:

```json
{ "relay_enabled": true, "provider_url": "http://127.0.0.1:18790", "cache_days": 30, "allow_stale": true }
```

Expected: both health endpoints succeed; scheduled feed updates remain disabled.

- [ ] **Step 3: Implement and run the real API acceptance script**

Create `run-e2e.mjs`:

```js
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const base = 'http://127.0.0.1:18791'
const headers = { Authorization: 'Bearer reviewed-admin-token', 'Content-Type': 'application/json' }
async function request(method, path, body, expected = 200) {
  const response = await fetch(`${base}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  const payload = await response.json()
  assert.equal(response.status, expected, `${method} ${path}: ${JSON.stringify(payload)}`)
  return payload
}
async function lookup(url) {
  return request('POST', '/api/url-verdict/lookup', { url })
}
async function providerStatus() {
  const response = await fetch('http://127.0.0.1:18790/v1/status', { headers: { Authorization: 'Bearer reviewed-provider-token' } })
  assert.equal(response.status, 200)
  return (await response.json()).sources
}

const initialEntries = await request('GET', '/api/reviewed-url-classifications')
const initialSources = (await providerStatus()).map((item) => item.name).sort()
const invalid = await request('POST', '/api/reviewed-url-classifications/import', { content: 'url,categories,comment\nhttps://one.example/,news,One\nhttps://bad.example/,not-a-label,Bad' }, 400)
assert.equal(invalid.row_errors[0].row, 3)
assert.equal((await request('GET', '/api/reviewed-url-classifications')).entries.length, initialEntries.entries.length)

const imported = await request('POST', '/api/reviewed-url-classifications/import', { content: 'url,categories,comment\nhttps://bet.hkjc.com/zh/?private=acceptance,gambling,HKJC review' }, 201)
assert.deepEqual(imported, { imported: 1, status: 'pending' })
let list = await request('GET', '/api/reviewed-url-classifications')
const entry = list.entries.find((item) => item.host === 'bet.hkjc.com')
assert.ok(entry)
assert.equal(entry.status, 'pending')
assert.equal(entry.url_scope, 'host')
assert.equal(JSON.stringify(entry).includes('private=acceptance'), false)
assert.deepEqual((await lookup('https://bet.hkjc.com/')).categories, ['unknown'])

await request('PATCH', `/api/reviewed-url-classifications/${encodeURIComponent(entry.id)}`, { action: 'approve' })
list = await request('GET', '/api/reviewed-url-classifications')
assert.equal(list.revision, 1)
assert.equal(list.publication.published_revision, 1)
assert.deepEqual((await lookup('https://bet.hkjc.com/')).categories, ['gambling'])

const manifest = await request('GET', '/api/policies/signed')
assert.equal(manifest.url_verdict_revision, 1)
assert.equal(manifest.url_verdict_revision_payload, `${manifest.version}\n1`)
assert.equal(Object.hasOwn(manifest.browser_sensor, 'url_verdict_revision'), false)
await request('POST', '/api/reviewed-url-classifications', { url: 'https://bet.hkjc.com/other', categories: ['news'] }, 400)
assert.equal((await request('GET', '/api/reviewed-url-classifications')).revision, 1)

const history = await request('GET', '/api/reviewed-url-classifications/audit')
assert.ok(history.audit.some((item) => item.entry_id === entry.id && item.action === 'submitted' && item.actor === 'management-admin'))
assert.ok(history.audit.some((item) => item.entry_id === entry.id && item.action === 'approved' && item.actor === 'management-admin'))
const stored = await readFile('.cache/reviewed-url-classification-acceptance/management-data/store.json', 'utf8')
assert.equal(stored.includes('private=acceptance'), false)
const sources = await providerStatus()
const reviewed = sources.find((item) => item.name === 'themis-reviewed')
assert.ok(reviewed)
assert.ok(reviewed.version.startsWith('1:'))
assert.equal(reviewed.entry_count, 1)
assert.deepEqual(sources.map((item) => item.name).filter((name) => name !== 'themis-reviewed').sort(), initialSources)
console.log(JSON.stringify({ result: 'PASS', entry_id: entry.id, revision: list.revision, categories: ['gambling'], reviewed_source: reviewed }, null, 2))
```

Run from the repository root after both isolated services are healthy:

```bash
node .cache/reviewed-url-classification-acceptance/run-e2e.mjs
```

Expected: pending isolation, approved publication, host-only persistence, signed revision, duplicate safety, and audit all pass against the real provider.

- [ ] **Step 4: Verify restart idempotency, revocation, and outage recovery**

Restart only isolated Management while the provider remains running. On startup, reconciliation must republish the identical revision without conflict; repeat the lookup and require `gambling`.

Revoke the entry through the API. Require revision 2, an empty approved snapshot, and lookup `unknown`. Verify the audit contains `revoked` and provider `themis-reviewed` reports zero reviewed rows without deleting other source statuses.

For outage recovery:

1. Submit and approve `https://recovery.example/` with category `business` while the provider is stopped.
2. Require an error response, but GET must still show the entry approved and publication status `failed`.
3. Restart the provider with the same database and use **Reconcile provider**.
4. Require lookup `business`, publication `published`, and no duplicate/stale revision error.
5. Stop and restart Management once more and require the same verdict after startup reconciliation.

- [ ] **Step 5: Build isolated Docker candidates and inspect packaging**

On the approved Docker build host, build new tags only:

```bash
docker build -f deploy/management.Dockerfile -t themis-management:reviewed-urls-candidate .
docker build -f deploy/url-verdict.Dockerfile -t themis-url-verdict:reviewed-urls-candidate .
```

Start both with loopback/test-only configuration and fresh disposable volumes. Require:

- Management image contains `server/url_category_catalog.json` and serves the new console/API.
- Provider image supports authenticated `PUT /v1/reviewed` and retains `/v1/verdict` compatibility.
- Repeat approve/lookup/revoke/restart checks in containers.
- Do not use Compose production project names, production volumes, host ports `8080/8081/18443/9092`, or existing production TLS/token files.

- [ ] **Step 6: Clean up and record evidence**

Stop every isolated process/container and remove only disposable registrations and containers. Preserve production volumes and images.

Write `acceptance-results.md` with:

- Source commit, Node/Go/browser versions, isolated policy/revision values, and database paths.
- Pending/import/approval/revoke/outage/restart outcomes with actual API evidence.
- Atomic-import zero-partial-write result and raw-query absence checks.
- Feed-conflict preservation from the Go provider test and container verdict results.
- Signed revision and endpoint cache test results.
- Docker packaging and cleanup evidence.
- **GO** only if every automated and isolated end-to-end gate passes; otherwise **NO-GO** with the exact failed requirement.

Production deployment, endpoint installer publication, feed-schedule changes, and policy enablement remain separate approvals.

- [ ] **Step 7: Commit source/test changes and open a reviewed PR**

Run:

```bash
git status --short
git diff --check
```

Expected: no generated assets, local data, credentials, or `.cache` files are tracked. Commit any remaining source/test corrections with a focused message, push the feature branch, and open a PR referencing this plan and the acceptance evidence. Monitor all four CI jobs and require success before merge.

---

## Self-Review Checklist

- Pending and rejected entries never reach the provider; approve/revoke are the only snapshot-changing actions.
- Atomic import rejects the entire file on structural, category, destination, duplicate, or size errors.
- Host-only persistence contains no imported path/query/fragment/credentials and no ordinary lookup destination history.
- The shared taxonomy prevents server/UI drift and remains present in the Management runtime image.
- Provider snapshots are monotonic, idempotent, bounded, empty-revocable, and additive to deterministic feeds.
- Serialized Management publication and startup reconciliation prevent stale write ordering and crash-free outage recovery.
- Signed revision changes only on approval/revoke and new agents invalidate old cached verdicts without breaking older manifest/agent compatibility.
- Console supports manual review, edit, approve/reject/revoke, CSV import, audit, publication status, and reconciliation.
- Real provider and Management acceptance covers both success and failure recovery; unit tests alone cannot establish GO.
- AI webpage analysis, unknown-candidate inference, model training, shared intent skills, false-positive suppression, and production rollout are explicitly outside this plan.
