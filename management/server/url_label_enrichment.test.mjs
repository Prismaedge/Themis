import test from 'node:test'
import assert from 'node:assert/strict'
import { URLLabelEnrichmentBroker } from './url_label_enrichment.mjs'
import { pendingLabel, completeLabel } from './url_label_enrichment_state.mjs'

function mediated(id = 'evt-one') {
  return {
    event_id: id, endpoint_id: 'WIN11-TEST', occurred_at: '2026-12-29T00:00:00Z',
    decision: { host: 'public.example', verdict: 'allow', coverage: { mediated: true, content_inspected: false }, findings: [] },
  }
}

const verdict = () => ({
  provider: 'test-provider', provider_version: 'v1', categories: ['business'], confidence: 1,
  expires_at: '2026-12-29T00:16:00Z', observed_at: '2026-12-29T00:01:00Z',
})

test('reconcile persists pending before deferred lookup and never duplicates the event', async () => {
  let release
  const gate = new Promise((resolve) => { release = resolve })
  const persisted = []
  const requested = []
  const original = mediated()
  const before = JSON.stringify(original.decision)
  const broker = new URLLabelEnrichmentBroker({
    lookup: async (url) => { requested.push(url); await gate; return verdict() },
    persist: async (event) => { persisted.push(structuredClone(event)) },
  })
  await broker.reconcile([original])
  assert.equal(persisted[0].url_label.status, 'pending')
  assert.deepEqual(requested, ['https://public.example/'])
  release()
  await broker.close()
  assert.equal(persisted.at(-1).url_label.status, 'classified')
  assert.equal(new Set(persisted.map((event) => event.event_id)).size, 1)
  assert.equal(JSON.stringify(persisted.at(-1).decision), before)
})

test('transient failures stop after three attempts and become unavailable', async () => {
  let attempts = 0
  const broker = new URLLabelEnrichmentBroker({
    lookup: async () => { attempts += 1; throw new Error('temporary') },
    persist: async () => {}, sleep: async () => {},
  })
  await broker.reconcile([mediated('evt-retry')])
  await broker.close()
  assert.equal(attempts, 3)
  assert.equal(broker.status().unavailable, 1)
  assert.equal(broker.status().pending, 0)
})

test('restart preserves the persisted attempt budget', async () => {
  let attempts = 0
  const pending = pendingLabel(mediated('evt-restart'), '2026-12-29T00:00:00Z')
  pending.url_label.attempts = 2
  const broker = new URLLabelEnrichmentBroker({
    lookup: async () => { attempts += 1; return verdict() }, persist: async () => {}, sleep: async () => {},
  })
  await broker.reconcile([pending])
  await broker.close()
  assert.equal(attempts, 1)
  assert.equal(broker.status().classified, 1)
})

test('private destinations become not-applicable without provider traffic', async () => {
  const original = mediated('evt-private')
  original.decision.host = '127.0.0.1'
  let lookups = 0
  const persisted = []
  const broker = new URLLabelEnrichmentBroker({
    lookup: async () => { lookups += 1; return verdict() }, persist: async (event) => { persisted.push(structuredClone(event)) },
  })
  await broker.reconcile([original])
  await broker.close()
  assert.equal(lookups, 0)
  assert.equal(persisted.at(-1).url_label.status, 'not_applicable')
})

test('persistence failure leaves pending work retryable without a false terminal result', async () => {
  let calls = 0
  let terminal = false
  const broker = new URLLabelEnrichmentBroker({
    lookup: async () => verdict(),
    persist: async (event) => {
      calls += 1
      if (calls === 2) throw new Error('database unavailable')
      if (event.url_label.status !== 'pending') terminal = true
    },
  })
  await broker.reconcile([mediated('evt-persist')])
  await broker.close()
  assert.equal(terminal, false)
  assert.equal(broker.status().unavailable, 0)
})

test('publication refresh requeues only unknown events for affected hosts and preserves decisions', async () => {
  const unknown = (id, host) => {
    const event = mediated(id)
    event.decision.host = host
    return completeLabel(pendingLabel(event, '2026-12-29T00:00:00Z'), { ...verdict(), categories: ['unknown'] }, '2026-12-29T00:01:00Z')
  }
  const affected = unknown('evt-workbuddy', 'www.workbuddy.ai')
  const unrelated = unknown('evt-unrelated', 'unrelated.example')
  const before = JSON.stringify(affected.decision)
  const requested = []
  const persisted = []
  const broker = new URLLabelEnrichmentBroker({
    lookup: async (url) => { requested.push(url); return { ...verdict(), categories: ['ai_tools'] } },
    persist: async (event) => { persisted.push(structuredClone(event)) },
  })
  await broker.reconcile([affected, unrelated], { refreshHosts: ['www.workbuddy.ai'] })
  await broker.close()
  assert.deepEqual(requested, ['https://www.workbuddy.ai/'])
  const refreshed = persisted.filter((event) => event.event_id === affected.event_id).at(-1)
  assert.equal(refreshed.url_label.status, 'classified')
  assert.deepEqual(refreshed.url_label.categories, ['ai_tools'])
  assert.equal(JSON.stringify(refreshed.decision), before)
  assert.equal(persisted.some((event) => event.event_id === unrelated.event_id), false)
})
