import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { SemanticAnalysisBroker, validateSemanticAnalysisResult } from './semantic_analysis.mjs'

const example = JSON.parse(await readFile(new URL('../../observability/examples/semantic-analysis-request.example.json', import.meta.url), 'utf8'))
const clone = (value) => structuredClone(value)

async function fixture(t, analyzers = {}, retryDelays = [], env = {}) {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-semantic-unit-'))
  const store = { events: [], policies: [], endpoints: [] }
  const broker = new SemanticAnalysisBroker({
    store, dataDir, autoStart: false, retryDelays, env: { THEMIS_SEMANTIC_ANALYSIS_ENABLED: '1', ...env },
    persist: async (value) => { value.updated_at = new Date().toISOString() },
    analyzers: {
      presidio: analyzers.presidio || (async () => [{ entity_type: 'PERSON', start: 0, end: 8, score: 0.9 }]),
      ai_guardrail: analyzers.ai_guardrail || (async () => ({ action: 'block', findings: [] })),
    },
  })
  t.after(async () => { await broker.close(); await rm(dataDir, { recursive: true, force: true }) })
  return { broker, store, dataDir }
}

test('broker encrypts content and produces observe-only sanitized results', async (t) => {
  const { broker, store, dataDir } = await fixture(t)
  const input = clone(example)
  input.content.text = 'TOP-SECRET-SEMANTIC-CONTENT'
  input.content.outbound_text = input.content.text
  input.context.local_findings[0].description = 'SENSITIVE-LOCAL-FINDING-DESCRIPTION'
  const submitted = await broker.submit(input, input.endpoint_id)
  assert.equal(submitted.status, 202)
  assert.equal((await broker.submit(input, input.endpoint_id)).status, 200)
  const changed = clone(input)
  changed.content.text = 'different-content'
  await assert.rejects(() => broker.submit(changed, input.endpoint_id), /different content/)
  const pending = store.semantic_analysis_jobs[0]
  assert.ok(pending.encryption.ciphertext)
  const serializedPending = JSON.stringify(store)
  assert.doesNotMatch(serializedPending, /TOP-SECRET-SEMANTIC-CONTENT/)
  assert.doesNotMatch(serializedPending, /SENSITIVE-LOCAL-FINDING-DESCRIPTION/)
  assert.doesNotMatch(await readFile(path.join(dataDir, 'keys', 'semantic-analysis-kek-v1.json'), 'utf8'), /TOP-SECRET/)

  await broker.drain()
  const job = store.semantic_analysis_jobs[0]
  assert.equal(job.status, 'completed')
  assert.equal(job.encryption, undefined)
  assert.equal(job.raw_content_retained, false)
  assert.ok(job.content_deleted_at)
  const result = store.semantic_analysis_results[0]
  assert.equal(result.status, 'completed')
  assert.equal(result.disposition, 'incident')
  assert.equal(result.results[0].findings[0].source, 'presidio')
  assert.equal(result.results[1].findings[0].action, 'observe')
  assert.equal(result.results[1].findings[0].description.includes('no blocking'), true)
  assert.equal(validateSemanticAnalysisResult(result).valid, true)
  assert.doesNotMatch(JSON.stringify(store), /TOP-SECRET-SEMANTIC-CONTENT|SENSITIVE-LOCAL-FINDING-DESCRIPTION/)
  assert.equal((await broker.cancel(input.analysis_id, input.endpoint_id)).status, 200, 'finalized cancellation is idempotent')
})

test('retry and partial analyzer failure preserve independent engine outcomes', async (t) => {
  let guardrailCalls = 0
  const { broker, store } = await fixture(t, {
    presidio: async () => { throw new Error('unavailable') },
    ai_guardrail: async () => {
      guardrailCalls += 1
      if (guardrailCalls < 3) throw new Error('unavailable')
      return { action: 'observe', findings: [], intent: { label: 'benign', confidence: 0.8 } }
    },
  }, [0, 0])
  const input = clone(example)
  await broker.submit(input, input.endpoint_id)
  await broker.drain()
  assert.equal(guardrailCalls, 3)
  const job = store.semantic_analysis_jobs[0]
  assert.equal(job.status, 'partial')
  assert.equal(job.attempts, 3)
  const result = store.semantic_analysis_results[0]
  assert.equal(result.results.find((item) => item.engine === 'presidio').status, 'failed')
  assert.equal(result.results.find((item) => item.engine === 'ai_guardrail').status, 'completed')
  assert.equal(validateSemanticAnalysisResult(result).valid, true)
})

test('raw content requires approval and is deleted after analysis', async (t) => {
  const { broker, store } = await fixture(t, {}, [], { THEMIS_SEMANTIC_RAW_ENABLED: '1', THEMIS_SEMANTIC_RAW_APPROVAL_REFERENCES: 'Change-2026-1216' })
  const input = clone(example)
  input.analysis_id = '4f0ea805-c4ac-4e4c-9e14-4f95b1e45d01'
  input.content.mode = 'raw'
  input.content.text = 'RAW-CONTENT-THAT-MUST-BE-DELETED'
  input.content.outbound_text = input.content.text
  input.content.raw_content_approved = true
  input.content.approval_reference = 'Change-2026-1216'
  input.content.retention_seconds = 3600
  input.content.redaction.status = 'not_applied'
  const unauthorized = clone(input)
  unauthorized.content.approval_reference = 'Unapproved-Change'
  await assert.rejects(() => broker.submit(unauthorized, input.endpoint_id), (error) => error.statusCode === 403)
  await broker.submit(input, input.endpoint_id)
  await broker.drain()
  const result = store.semantic_analysis_results[0]
  assert.equal(result.content_handling.mode, 'raw')
  assert.equal(result.content_handling.raw_content_retained, false)
  assert.ok(result.content_handling.content_deleted_at)
  assert.equal(validateSemanticAnalysisResult(result).valid, true)
  assert.doesNotMatch(JSON.stringify(store), /RAW-CONTENT-THAT-MUST-BE-DELETED/)
})

test('administrator policy gates analysis and raw content independently', async (t) => {
  const disabled = await fixture(t, {}, [], { THEMIS_SEMANTIC_ANALYSIS_ENABLED: '0' })
  await assert.rejects(() => disabled.broker.submit(clone(example), example.endpoint_id), (error) => error.statusCode === 503)
  assert.equal(disabled.store.semantic_analysis_jobs.length, 0)
  const rawDenied = await fixture(t)
  const input = clone(example)
  input.content.mode = 'raw'
  input.content.raw_content_approved = true
  input.content.approval_reference = 'Change-2026-1216'
  input.content.retention_seconds = 3600
  await assert.rejects(() => rawDenied.broker.submit(input, input.endpoint_id), (error) => error.statusCode === 403)
  assert.equal(rawDenied.store.semantic_analysis_jobs.length, 0)
})

test('endpoint allowlist limits canary submissions to authorized SIC identities', async (t) => {
  const { broker, store } = await fixture(t, {}, [], { THEMIS_SEMANTIC_ENDPOINT_ALLOWLIST: example.endpoint_id })
  assert.equal((await broker.submit(clone(example), example.endpoint_id)).status, 202)
  const other = clone(example)
  other.analysis_id = '4f0ea805-c4ac-4e4c-9e14-4f95b1e45d01'
  other.endpoint_id = 'OTHER-ENDPOINT'
  await assert.rejects(() => broker.submit(other, other.endpoint_id), (error) => error.statusCode === 403)
  assert.equal(store.semantic_analysis_jobs.length, 1)
  assert.equal(broker.summary().endpoint_allowlist_count, 1)
})

test('queue limits return 429 without discarding encrypted jobs', async (t) => {
  const { broker, store } = await fixture(t)
  const ids = [
    '7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1', '4f0ea805-c4ac-4e4c-9e14-4f95b1e45d01',
    'bdaf5570-c3cc-4a6d-a810-91d631b1b679', '2b8734e2-66ad-4e88-9e7f-1f356b33a6c2',
  ]
  for (const analysisID of ids) {
    const input = clone(example)
    input.analysis_id = analysisID
    assert.equal((await broker.submit(input, input.endpoint_id)).status, 202)
  }
  const fifth = clone(example)
  fifth.analysis_id = '6b7c8d9e-0f1a-4b3c-8d2e-4f7093a5b6c7'
  await assert.rejects(() => broker.submit(fifth, fifth.endpoint_id), (error) => error.statusCode === 429)
  assert.equal(store.semantic_analysis_jobs.length, 4)
  assert.ok(store.semantic_analysis_jobs.every((job) => job.encryption?.ciphertext))
})

test('a replacement broker recovers queued encrypted work with the same key', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-semantic-recovery-'))
  const store = { events: [], policies: [], endpoints: [] }
  const first = new SemanticAnalysisBroker({ store, dataDir, autoStart: false, env: { THEMIS_SEMANTIC_ANALYSIS_ENABLED: '1' } })
  const input = clone(example)
  await first.submit(input, input.endpoint_id)
  store.semantic_analysis_jobs[0].status = 'processing'
  await first.close()
  const second = new SemanticAnalysisBroker({
    store, dataDir, autoStart: false, env: { THEMIS_SEMANTIC_ANALYSIS_ENABLED: '1' },
    analyzers: {
      presidio: async () => [],
      ai_guardrail: async () => ({ action: 'observe', findings: [] }),
    },
  })
  t.after(async () => { await second.close(); await rm(dataDir, { recursive: true, force: true }) })
  assert.equal(store.semantic_analysis_jobs[0].status, 'queued')
  await second.drain()
  assert.equal(store.semantic_analysis_jobs[0].status, 'completed')
  assert.equal(store.semantic_analysis_results.length, 1)
})

test('expiry and cancellation remove pending content without analyzer calls', async (t) => {
  let calls = 0
  const { broker, store } = await fixture(t, {
    presidio: async () => { calls += 1; return [] },
    ai_guardrail: async () => { calls += 1; return { action: 'observe', findings: [] } },
  })
  const input = clone(example)
  input.content.retention_seconds = 0
  await broker.submit(input, input.endpoint_id)
  await broker.drain()
  assert.equal(calls, 0)
  assert.equal(store.semantic_analysis_jobs[0].status, 'cancelled')
  assert.equal(store.semantic_analysis_jobs[0].encryption, undefined)
  assert.equal(store.semantic_analysis_results[0].status, 'cancelled')
  assert.equal(validateSemanticAnalysisResult(store.semantic_analysis_results[0]).valid, true)
})
