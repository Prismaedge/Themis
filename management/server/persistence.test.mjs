import assert from 'node:assert/strict'
import test from 'node:test'
import { PersistentStore, EvidenceArchive, redactedArtifact } from './persistence.mjs'

class RecordingPool {
  constructor() { this.state = null; this.events = new Map(); this.commits = 0; this.upserts = 0 }
  async query(sql, parameters = []) {
    if (sql.startsWith('SELECT payload FROM themis_state')) return { rows: this.state ? [{ payload: this.state }] : [] }
    if (sql.startsWith('SELECT payload FROM themis_events')) return { rows: [...this.events.values()].map((payload) => ({ payload })) }
    if (sql.startsWith('SELECT event_id FROM themis_events')) return { rows: [...this.events.keys()].map((event_id) => ({ event_id })) }
    if (sql.startsWith('INSERT INTO themis_state')) this.state = parameters[0]
    if (sql.startsWith('INSERT INTO themis_events')) {
      this.events.set(parameters[0], parameters[3])
      this.upserts += 1
    }
    if (sql === 'COMMIT') this.commits += 1
    return { rows: [] }
  }
  connect() { return { query: this.query.bind(this), release() {} } }
  async end() {}
}

test('Postgres adapter migrates and upserts events transactionally', async (t) => {
  const pool = new RecordingPool()
  const store = new PersistentStore({ pool })
  t.after(() => store.close())
  const event = { event_id: 'evt-one', endpoint_id: 'WIN11-TEST', occurred_at: '2026-11-25T01:00:00Z', decision: { verdict: 'allow' } }
  const loaded = await store.load({ version: 1, policies: [], endpoints: [], events: [event] })
  assert.equal(loaded.events.length, 1)
  const enriched = { ...event, decision: { verdict: 'allow', findings: [{ kind: 'pii' }] } }
  await store.save(loaded, [enriched])
  const restored = await store.load({ version: 1, policies: [], events: [event] })
  assert.equal(restored.events.length, 1)
  assert.equal(restored.events[0].decision.findings[0].kind, 'pii')
  assert.equal(pool.commits, 2)
  assert.equal(pool.upserts, 2)
})

test('S3 archive contains only the redacted event contract', async () => {
  const writes = []
  const archive = new EvidenceArchive({ client: {}, bucket: 'themis-test', putObject: async (_client, input) => { writes.push(input) } })
  archive.enqueue({ event_id: 'evt-safe', endpoint_id: 'WIN11-TEST', occurred_at: '2026-11-25T01:00:00Z', decision: { verdict: 'allow' }, redacted_text: '[REDACTED]', authorization: 'must-not-be-archived', cookie: 'must-not-be-archived' })
  await archive.close()
  assert.equal(writes.length, 1)
  assert.ok(!writes[0].Body.includes('must-not-be-archived'))
  assert.deepEqual(Object.keys(redactedArtifact({ event_id: 'evt-safe' })), ['event_id', 'endpoint_id', 'occurred_at', 'decision', 'redacted_text', 'policy_hash'])
})


test('Postgres recovery keeps the newest timestamped console configuration', async (t) => {
  const pool = new RecordingPool()
  const store = new PersistentStore({ pool })
  t.after(() => store.close())
  pool.state = {
    themis_legacy_migrated: true,
    updated_at: '2026-11-29T10:00:00.000Z',
    policies: [{ id: 'secret-egress', action: 'observe', updated_at: '2026-11-29T10:00:00.000Z' }],
    connection_profiles: [{ id: 'gemini', inspection_mode: 'discovery', inspection_domains: ['gemini.google.com'], updated_at: '2026-11-29T10:00:00.000Z' }],
    presidio_settings: { minimum_score: 0.4, updated_at: '2026-11-29T10:00:00.000Z' },
    events: [],
  }
  const loaded = await store.load({
    updated_at: '2026-11-29T11:50:51.958Z',
    policies: [{ id: 'secret-egress', action: 'block', updated_at: '2026-11-29T11:00:00.000Z' }],
    connection_profiles: [{ id: 'gemini', inspection_mode: 'conversation', inspection_domains: ['gemini.google.com', 'geminiweb-pa.clients6.google.com'], updated_at: '2026-11-29T11:50:51.958Z' }],
    presidio_settings: { minimum_score: 0.2, updated_at: '2026-11-29T11:00:00.000Z' },
    events: [],
  })
  assert.equal(loaded.policies[0].action, 'block')
  assert.equal(loaded.connection_profiles[0].inspection_mode, 'conversation')
  assert.ok(loaded.connection_profiles[0].inspection_domains.includes('geminiweb-pa.clients6.google.com'))
  assert.equal(loaded.presidio_settings.minimum_score, 0.2)
  assert.equal(pool.state.connection_profiles[0].inspection_mode, 'conversation', 'reconciled metadata must be persisted before serving')
})

test('Postgres recovery does not replace newer persistent settings with stale local metadata', async (t) => {
  const pool = new RecordingPool()
  const store = new PersistentStore({ pool })
  t.after(() => store.close())
  pool.state = {
    themis_legacy_migrated: true,
    connection_profiles: [{ id: 'gemini', inspection_mode: 'conversation', inspection_domains: ['gemini.google.com'], updated_at: '2026-11-29T12:00:00.000Z' }],
    presidio_settings: { minimum_score: 0.7, updated_at: '2026-11-29T12:00:00.000Z' },
    events: [],
  }
  const loaded = await store.load({
    connection_profiles: [{ id: 'gemini', inspection_mode: 'discovery', inspection_domains: [], updated_at: '2026-11-29T10:00:00.000Z' }],
    presidio_settings: { minimum_score: 0.1, updated_at: '2026-11-29T10:00:00.000Z' },
    events: [],
  })
  assert.equal(loaded.connection_profiles[0].inspection_mode, 'conversation')
  assert.equal(loaded.presidio_settings.minimum_score, 0.7)
})

test('Postgres recovery imports JSONL events missing from an already-migrated store', async (t) => {
  const pool = new RecordingPool()
  const store = new PersistentStore({ pool })
  t.after(() => store.close())
  pool.state = { themis_legacy_migrated: true, events: [] }
  const retained = { event_id: 'evt-retained', endpoint_id: 'WIN11-TEST', occurred_at: '2026-11-25T01:00:00Z', decision: { verdict: 'allow' } }
  const recovered = { event_id: 'evt-recovered', endpoint_id: 'WIN11-TEST', occurred_at: '2026-12-04T01:00:00Z', decision: { verdict: 'allow' } }
  pool.events.set(retained.event_id, retained)
  const loaded = await store.load({ version: 1, policies: [], endpoints: [], events: [retained, recovered] })
  assert.deepEqual(new Set(loaded.events.map((event) => event.event_id)), new Set(['evt-retained', 'evt-recovered']))
  assert.equal(pool.upserts, 1, 'only the missing JSONL event should be inserted')
  assert.equal(pool.commits, 1)
})

test('Postgres adapter normalizes JSONB-unsupported Unicode without mutating evidence', async (t) => {
  const pool = new RecordingPool()
  const store = new PersistentStore({ pool })
  t.after(() => store.close())
  const event = {
    event_id: 'evt-unicode', endpoint_id: 'WIN11-TEST', occurred_at: '2026-12-04T01:00:00Z',
    decision: { verdict: 'allow' }, redacted_text: 'lone\uD800 null\u0000 valid 😀',
  }
  await store.save({ events: [event] }, [event])
  const persisted = pool.events.get(event.event_id)
  assert.equal(persisted.redacted_text, 'lone� null� valid 😀')
  assert.equal(event.redacted_text, 'lone\uD800 null\u0000 valid 😀')
})
