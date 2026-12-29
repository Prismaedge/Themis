# Asynchronous URL Label Enrichment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add host-only asynchronous URL category metadata to new and recent mediated events without changing their original decisions or delaying ingestion.

**Architecture:** A pure enrichment-state module owns validation and immutable transitions. A bounded Management broker schedules and persists work; existing event upserts preserve the same event ID. A shared UI selector gives the Events table, CSV export, and drawer identical original/enriched/pending states.

**Tech Stack:** Node.js 26 built-ins, React 19/TypeScript, AJV JSON Schema, existing Management Postgres/JSONL persistence, existing authenticated URL verdict relay.

## Global Constraints

- Original `decision` remains byte-for-byte unchanged and event IDs remain stable.
- Backfill only the latest 200 events; new events use the same idempotent path.
- Query only `https://<normalized-public-host>/`; never send paths, queries, fragments, content, credentials, endpoint users, or IP addresses.
- Worker concurrency 2, pending cap 1,000, three attempts, 5-second lookup timeout.
- No enforcement changes, AI candidate recording, automatic publication, agent changes, or Browser Sensor changes.
- Production deployment requires separate explicit approval after implementation verification.

---

### Task 1: Immutable Enrichment State and Event Contracts

**Files:**
- Create: `management/server/url_label_enrichment_state.mjs`
- Create: `management/server/url_label_enrichment_state.test.mjs`
- Modify: `management/src/types.ts`
- Modify: `schemas/observability/v1/security-event.schema.json`
- Modify: `schemas/observability/v2/security-event.schema.json`
- Modify: `observability/tools/validate.mjs`

**Interfaces:**
- Produces: `eligibleLabelHost(event): string`, `pendingLabel(event, at): event`, `completeLabel(event, verdict, at): event`, `failedLabel(event, errorClass, at): event`, `notApplicableLabel(event, errorClass, at): event`.
- Produces TypeScript `UrlLabelEnrichment` and `ThemisEvent.url_label?: UrlLabelEnrichment`.

- [ ] **Step 1: Write failing immutable-transition tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { completeLabel, eligibleLabelHost, failedLabel, pendingLabel } from './url_label_enrichment_state.mjs'

const event = () => ({
  event_id: 'evt-mediated', endpoint_id: 'WIN11-TEST', occurred_at: '2026-12-29T00:00:00Z',
  decision: { host: 'gemini.google.com', verdict: 'allow', coverage: { mediated: true, content_inspected: false }, findings: [] },
})

test('pending and completed enrichment preserve the original decision and event identity', () => {
  const original = event()
  const before = JSON.stringify(original.decision)
  const pending = pendingLabel(original, '2026-12-29T00:01:00Z')
  assert.equal(pending.url_label.status, 'pending')
  assert.equal(JSON.stringify(pending.decision), before)
  const completed = completeLabel(pending, {
    provider: 'test-provider', provider_version: 'v1', categories: ['business'], confidence: 0.8,
    expires_at: '2026-12-29T00:16:00Z', observed_at: '2026-12-29T00:01:01Z',
  }, '2026-12-29T00:01:02Z')
  assert.equal(completed.url_label.status, 'classified')
  assert.deepEqual(completed.url_label.categories, ['business'])
  assert.equal(completed.event_id, original.event_id)
  assert.equal(JSON.stringify(completed.decision), before)
})

test('unknown and terminal failure remain distinct', () => {
  const pending = pendingLabel(event(), '2026-12-29T00:01:00Z')
  assert.equal(completeLabel(pending, { categories: ['unknown'], provider: 'p', provider_version: '1', confidence: 0, expires_at: '2026-12-29T00:16:00Z' }, '2026-12-29T00:01:02Z').url_label.status, 'unknown')
  assert.equal(failedLabel(pending, 'provider_unavailable', '2026-12-29T00:02:00Z').url_label.status, 'unavailable')
})

test('eligibility is mediated, host-only, public, and free of original categories', () => {
  assert.equal(eligibleLabelHost(event()), 'gemini.google.com')
  const original = event()
  original.decision.destination_categories = ['business']
  assert.equal(eligibleLabelHost(original), '')
  const privateHost = event()
  privateHost.decision.host = '127.0.0.1'
  assert.equal(eligibleLabelHost(privateHost), '')
})
```

- [ ] **Step 2: Run tests and schema validation to verify RED**

Run: `node --test server/url_label_enrichment_state.test.mjs && npm --prefix ../observability run validate`
Expected: FAIL because the state module and `url_label` contract do not exist.

- [ ] **Step 3: Implement pure state transitions**

```js
import { isIP } from 'node:net'
import { domainToASCII } from 'node:url'

export const labelStates = new Set(['pending', 'classified', 'unknown', 'unavailable', 'not_applicable'])
const clone = (event) => ({ ...event, url_label: { ...event.url_label } })

export function eligibleLabelHost(event) {
  if (event?.decision?.coverage?.mediated !== true || event?.decision?.destination_categories?.length) return ''
  if (event?.url_label && event.url_label.status !== 'pending') return ''
  const host = domainToASCII(String(event?.decision?.host || '').trim().toLowerCase().replace(/\.$/, ''))
  if (!host || host.length > 253 || isIP(host) || !host.includes('.') || /(?:^|\.)(?:local|internal|home|lan)$/.test(host)) return ''
  return host
}

export function pendingLabel(event, at) {
  if (event.url_label?.status === 'pending') return event
  return { ...clone(event), url_label: {
    schema_version: 'themis.url_label_enrichment.v1', status: 'pending', categories: [], provider: '', provider_version: '',
    source: 'management_async_enrichment', requested_at: at, observed_at: '', completed_at: '', attempts: 0, error_class: '',
  } }
}

export function completeLabel(event, verdict, at) {
  const categories = [...new Set(verdict.categories || [])]
  return { ...clone(event), url_label: {
    ...event.url_label, status: categories.length === 1 && categories[0] === 'unknown' ? 'unknown' : 'classified',
    categories, provider: verdict.provider, provider_version: verdict.provider_version,
    observed_at: verdict.observed_at || at, completed_at: at, expires_at: verdict.expires_at, error_class: '',
  } }
}

export function failedLabel(event, errorClass, at) {
  return { ...clone(event), url_label: { ...event.url_label, status: 'unavailable', completed_at: at, error_class: String(errorClass).slice(0, 64) } }
}

export function notApplicableLabel(event, errorClass, at) {
  return { ...clone(event), url_label: { ...event.url_label, status: 'not_applicable', completed_at: at, error_class: String(errorClass).slice(0, 64) } }
}
```

Add the same closed optional `url_label` object to both security-event schemas with required `schema_version`, `status`, `categories`, `source`, `requested_at`, `attempts`, and `error_class`; set `additionalProperties: false` and restrict status to the five declared states. Add a valid enriched fixture to `observability/tools/validate.mjs` and assert `decision` remains unchanged in the fixture test.

- [ ] **Step 4: Run focused tests and validation to verify GREEN**

Run: `node --test server/url_label_enrichment_state.test.mjs && npm --prefix ../observability run validate`
Expected: PASS for all state tests and all observability fixtures.

- [ ] **Step 5: Commit Task 1**

```bash
git add management/server/url_label_enrichment_state.mjs management/server/url_label_enrichment_state.test.mjs management/src/types.ts schemas/observability/v1/security-event.schema.json schemas/observability/v2/security-event.schema.json observability/tools/validate.mjs
git commit -m "feat: add asynchronous URL label event contract"
```

### Task 2: Bounded Idempotent Broker

**Files:**
- Create: `management/server/url_label_enrichment.mjs`
- Create: `management/server/url_label_enrichment.test.mjs`

**Interfaces:**
- Consumes Task 1 transition functions.
- Produces `new URLLabelEnrichmentBroker({ lookup, persist, concurrency?, maxPending?, sleep? })`, `reconcile(events): Promise<void>`, `status(): object`, `close(): Promise<void>`.

- [ ] **Step 1: Write deferred-completion, retry, and restart tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { URLLabelEnrichmentBroker } from './url_label_enrichment.mjs'
import { pendingLabel } from './url_label_enrichment_state.mjs'

function mediated(id) {
  return { event_id: id, endpoint_id: 'WIN11-TEST', occurred_at: new Date().toISOString(), decision: { host: 'public.example', verdict: 'allow', coverage: { mediated: true, content_inspected: false }, findings: [] } }
}

test('reconcile persists pending before deferred lookup completes and never duplicates the event', async () => {
  let release
  const gate = new Promise((resolve) => { release = resolve })
  const persisted = []
  const broker = new URLLabelEnrichmentBroker({
    lookup: async () => { await gate; return { provider: 'p', provider_version: '1', categories: ['business'], confidence: 1, expires_at: new Date(Date.now() + 60000).toISOString() } },
    persist: async (event) => { persisted.push(structuredClone(event)) },
  })
  await broker.reconcile([mediated('evt-one')])
  assert.equal(persisted[0].url_label.status, 'pending')
  release()
  await broker.close()
  assert.equal(persisted.at(-1).url_label.status, 'classified')
  assert.equal(new Set(persisted.map((event) => event.event_id)).size, 1)
})

test('restart resumes persisted pending work and transient failures remain bounded', async () => {
  let attempts = 0
  const broker = new URLLabelEnrichmentBroker({
    lookup: async () => { attempts += 1; throw new Error('temporary') },
    persist: async () => {}, sleep: async () => {},
  })
  await broker.reconcile([pendingLabel(mediated('evt-retry'), new Date().toISOString())])
  await broker.close()
  assert.equal(attempts, 3)
  assert.equal(broker.status().unavailable, 1)
})
```

- [ ] **Step 2: Run broker tests to verify RED**

Run: `node --test server/url_label_enrichment.test.mjs`
Expected: FAIL because `URLLabelEnrichmentBroker` is not implemented.

- [ ] **Step 3: Implement the bounded broker**

```js
import { completeLabel, eligibleLabelHost, failedLabel, notApplicableLabel, pendingLabel } from './url_label_enrichment_state.mjs'

export class URLLabelEnrichmentBroker {
  constructor({ lookup, persist, concurrency = 2, maxPending = 1000, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) }) {
    Object.assign(this, { lookup, persist, concurrency, maxPending, sleep })
    this.queue = []
    this.keys = new Set()
    this.active = 0
    this.closed = false
    this.counts = { pending: 0, classified: 0, unknown: 0, unavailable: 0, not_applicable: 0 }
  }

  async reconcile(events) {
    const recent = [...events].sort((a, b) => String(b.occurred_at).localeCompare(String(a.occurred_at))).slice(0, 200)
    for (const original of recent) {
      if (this.closed || this.keys.has(original.event_id)) continue
      const host = eligibleLabelHost(original)
      if (!host) continue
      if (this.queue.length >= this.maxPending) break
      const event = pendingLabel(original, new Date().toISOString())
      this.keys.add(event.event_id)
      this.queue.push({ event, host })
      this.counts.pending += 1
      await this.persist(event)
    }
    this.pump()
  }

  pump() {
    while (!this.closed && this.active < this.concurrency && this.queue.length) {
      const job = this.queue.shift()
      this.active += 1
      void this.run(job).finally(() => { this.active -= 1; this.pump() })
    }
  }

  async run({ event, host }) {
    let current = event
    try {
      for (let attempt = (current.url_label.attempts || 0) + 1; attempt <= 3; attempt += 1) {
        current = { ...current, url_label: { ...current.url_label, attempts: attempt } }
        try {
          const verdict = await this.lookup({ url: `https://${host}/`, event: current })
          current = completeLabel(current, verdict, new Date().toISOString())
          await this.persist(current)
          this.counts.pending -= 1
          this.counts[current.url_label.status] += 1
          return
        } catch (error) {
          if (attempt < 3) await this.sleep(attempt === 1 ? 60000 : 300000)
        }
      }
      current = failedLabel(current, 'provider_unavailable', new Date().toISOString())
    } catch {
      current = notApplicableLabel(current, 'invalid_destination', new Date().toISOString())
    }
    await this.persist(current)
    this.counts.pending -= 1
    this.counts[current.url_label.status] += 1
  }

  status() {
    return { ...this.counts, active: this.active, queued: this.queue.length }
  }

  async close() {
    this.closed = true
    while (this.active) await new Promise((resolve) => setTimeout(resolve, 5))
  }
}
```

- [ ] **Step 4: Run broker and state tests to verify GREEN**

Run: `node --test server/url_label_enrichment.test.mjs server/url_label_enrichment_state.test.mjs`
Expected: PASS; deferred lookup completes after pending persistence and retry count is exactly three.

- [ ] **Step 5: Commit Task 2**

```bash
git add management/server/url_label_enrichment.mjs management/server/url_label_enrichment.test.mjs
git commit -m "feat: add bounded URL label enrichment broker"
```

### Task 3: Management Persistence and Ingestion Wiring

**Files:**
- Modify: `management/server/index.mjs`
- Create: `management/server/url_label_enrichment_integration.test.mjs`

**Interfaces:**
- Consumes `URLLabelEnrichmentBroker.reconcile(events)` and `lookupURLVerdict(store, input)`.
- Produces asynchronous pending/terminal persistence through existing `pendingEvents`, `persist`, and bootstrap projections.

- [ ] **Step 1: Write a real-server integration test with a delayed loopback provider**

```js
test('ingestion returns before deferred enrichment and bootstrap later exposes the same event', async () => {
  const provider = startDeferredProvider()
  const server = await startManagement({ providerURL: provider.url, relayEnabled: true })
  const input = mediatedEvent('evt-async-label')
  const originalDecision = JSON.stringify(input.decision)
  const response = await server.ingest(input)
  assert.equal(response.status, 202)
  assert.equal(provider.completed, false)
  const pending = await server.event(input.event_id)
  assert.equal(pending.url_label.status, 'pending')
  provider.release({ categories: ['business'], provider: 'test-provider', provider_version: 'v1' })
  const completed = await server.waitForLabel(input.event_id, 'classified')
  assert.equal(completed.event_id, input.event_id)
  assert.equal(JSON.stringify(completed.decision), originalDecision)
  assert.equal((await server.events()).filter((event) => event.event_id === input.event_id).length, 1)
  await server.close()
  await provider.close()
})
```

Implement the test helpers using the existing server test pattern, a loopback HTTP provider (allowed by `validateProviderURL`), and no production credentials or external network.

- [ ] **Step 2: Run integration test to verify RED**

Run: `node --test server/url_label_enrichment_integration.test.mjs`
Expected: FAIL because ingestion/bootstrap have no asynchronous enrichment.

- [ ] **Step 3: Wire the broker without awaiting it in ingestion**

```js
const urlLabelBroker = new URLLabelEnrichmentBroker({
  lookup: async ({ url }) => lookupURLVerdict(await load(), { url }),
  persist: async (event) => {
    pendingEvents.push(event)
    await persist(await load())
  },
})

// Immediately after successful event ingestion persistence:
void urlLabelBroker.reconcile(store.events)

// Once after initial load/startup, for recent backfill:
void urlLabelBroker.reconcile(store.events)

// Health projection:
url_label_enrichment: urlLabelBroker.status()
```

Import the broker, gate scheduling on `THEMIS_URL_LABEL_ENRICHMENT_ENABLED !== '0'`, and keep the relay-disabled state from creating a retry loop. Ensure the existing duplicate/correlation merge preserves `url_label` unless producer categories take precedence.

- [ ] **Step 4: Run integration and existing event tests to verify GREEN**

Run: `node --test server/url_label_enrichment_integration.test.mjs server/event_envelope_routes.test.mjs server/correlation_recovery.test.mjs`
Expected: PASS; ingestion is non-blocking and event identity/decision remain stable.

- [ ] **Step 5: Commit Task 3**

```bash
git add management/server/index.mjs management/server/url_label_enrichment_integration.test.mjs
git commit -m "feat: enrich mediated event URL labels asynchronously"
```

### Task 4: Shared Table, CSV, and Drawer Projection

**Files:**
- Create: `management/src/urlLabel.ts`
- Create: `management/src/urlLabel.test.ts`
- Modify: `management/src/browserEventMetadata.ts`
- Modify: `management/src/eventAvailability.ts`
- Modify: `management/src/eventAvailability.test.ts`

**Interfaces:**
- Produces `selectEventURLLabel(event): { ids: string[]; state: string; reason: string; source: string; observedAt?: string }`.

- [ ] **Step 1: Write failing shared-selector tests**

```ts
import test from 'node:test'
import assert from 'node:assert/strict'
import { selectEventURLLabel } from './urlLabel.ts'

test('original categories win and asynchronous states are explicit', () => {
  const original = { decision: { destination_categories: ['adult_content'], coverage: { mediated: false } } }
  assert.deepEqual(selectEventURLLabel(original).ids, ['adult_content'])
  const pending = { decision: { coverage: { mediated: true } }, url_label: { status: 'pending', categories: [] } }
  assert.equal(selectEventURLLabel(pending).state, 'pending')
  const enriched = { decision: { coverage: { mediated: true } }, url_label: { status: 'classified', categories: ['business'], provider: 'p', completed_at: 'now' } }
  assert.deepEqual(selectEventURLLabel(enriched).ids, ['business'])
})
```

- [ ] **Step 2: Run selector and resolver tests to verify RED**

Run: `node --experimental-strip-types --test src/urlLabel.test.ts src/eventAvailability.test.ts`
Expected: FAIL because the selector and enrichment projection do not exist.

- [ ] **Step 3: Implement the selector and use it in both projections**

```ts
export function selectEventURLLabel(event) {
  const original = event.decision.destination_categories || []
  if (original.length) return { ids: original, state: original.includes('unknown') ? 'unknown' : 'present', reason: '', source: 'destination categories', observedAt: event.occurred_at }
  const label = event.url_label
  if (!label) return { ids: [], state: event.decision.coverage.mediated ? 'not_collected' : 'legacy_unavailable', reason: 'url_categories_not_recorded', source: 'event producer' }
  return {
    ids: label.categories || [], state: label.status === 'classified' ? 'present' : label.status,
    reason: label.error_class || `url_label_${label.status}`,
    source: label.source || 'management_async_enrichment', observedAt: label.completed_at || label.requested_at,
  }
}
```

Map IDs through `url_category_catalog.json` in `browserEventMetadata.ts`; use `URL label lookup pending`, `URL label provider unavailable`, `Not applicable for this destination`, and the specified unknown/not-collected text. CSV uses the same display string even when no IDs exist.

- [ ] **Step 4: Run UI and Management build checks to verify GREEN**

Run: `node --experimental-strip-types --test src/urlLabel.test.ts src/eventAvailability.test.ts && npm run lint && npm run build`
Expected: PASS and successful TypeScript/Vite build.

- [ ] **Step 5: Commit Task 4**

```bash
git add management/src/urlLabel.ts management/src/urlLabel.test.ts management/src/browserEventMetadata.ts management/src/eventAvailability.ts management/src/eventAvailability.test.ts
git commit -m "feat: show asynchronous URL labels in event views"
```

### Task 5: Full Verification and Release Review

**Files:**
- Modify only files required to fix failures observed in this task; each fix requires its own preceding regression test.

- [ ] **Step 1: Run all focused Management tests**

Run: `node --test server/url_label_enrichment_state.test.mjs server/url_label_enrichment.test.mjs server/url_label_enrichment_integration.test.mjs server/channel_policies.test.mjs server/event_envelope_routes.test.mjs && node --experimental-strip-types --test src/urlLabel.test.ts src/eventAvailability.test.ts`
Expected: all tests pass with zero failures.

- [ ] **Step 2: Run authoritative Management and observability gates**

Run: `npm run lint && npm run build && npm --prefix ../observability run validate`
Expected: lint clean, build succeeds, every schema fixture validates.

- [ ] **Step 3: Run Browser Sensor and agent regression gates**

Run from `browser-extension`: `npm test`
Expected: 102/102 pass.

Run from `agent`: `../../tools/go/go/bin/go.exe test -count=1 ./themis ./internal/browserproto ./cmd/themis`
Expected: all packages pass.

- [ ] **Step 4: Review the exact release diff and privacy invariants**

Run: `git diff --check && git diff --stat && git status --short`
Confirm no credentials, raw event content, generated artifacts, local logs, unrelated planning documents, agent changes, or Browser Sensor changes are staged for this feature.

- [ ] **Step 5: Commit any final reviewed fixes**

```bash
git add management/server management/src management/tests schemas/observability observability/tools/validate.mjs
git commit -m "test: verify asynchronous URL label enrichment"
```

Stop after local verification. Do not deploy Management or backfill production events without explicit owner approval.
