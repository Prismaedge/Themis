import test from 'node:test'
import assert from 'node:assert/strict'
import { URLClassificationBroker } from './url_classification.mjs'

const unknown = { categories: ['unknown'] }
const candidate = (host = 'public.example') => ({
  candidate_id: `candidate-${host}`, host, state: 'pending', attempts: 0, analysis_revision: 0, last_error_class: '',
})
const evidence = () => ({
  final_url: 'https://public.example/', fetch_status: 'success', title: 'Synthetic business fixture', language: 'en',
  text: 'Business software and accounting services.', truncated: false, evidence_content_sha256: 'a'.repeat(64), extraction_version: 'static-html-v1',
})
const result = () => ({
  schema_version: 1, categories: ['business'], primary_category: 'business', decision: 'suggest', confidence: 0.8,
  confidence_basis: 'model_reported_unvalidated', analysis_mode: 'webpage_content', fetch_status: 'success',
  final_url: 'https://public.example/', content_language: 'en', content_truncated: false,
  evidence_content_sha256: 'a'.repeat(64), extraction_version: 'static-html-v1', evidence_summary: ['Synthetic business fixture'],
  taxonomy_version: 'tax-v1', skill_id: 'url.classification', skill_version: 'v1', model_version: 'qwen-test', adapter_version: '',
})
const identity = (ai_role = 'core_product') => ({
  schema_version: 'themis.url_product_identity.v1', product_name: 'Synthetic product', product_type: 'ai_assistant', ai_role,
  confidence: 0.9, confidence_basis: 'model_reported_unvalidated', evidence_summary: ['Synthetic identity evidence'],
  final_url: 'https://public.example/', content_language: 'en', content_truncated: false,
  evidence_content_sha256: 'a'.repeat(64), extraction_version: 'static-html-v1',
  skill_id: 'url.product_identity', skill_version: 'v1', model_version: 'qwen-test',
})

function fixture(options = {}) {
  const store = { url_classification_candidates: { revision: 0, entries: [candidate()], associations: {} } }
  const broker = new URLClassificationBroker({
    store, persist: async () => {}, recheck: async () => unknown,
    fetchEvidence: async () => evidence(), classify: async () => result(),
    sleep: async () => {}, schedule: (callback) => setImmediate(callback), ...options,
  })
  return { store, broker }
}

function deferred() {
  let release
  const promise = new Promise((resolve) => { release = resolve })
  return { promise, release }
}

test('candidate submission finishes before deferred evidence and inference and retains no raw content', async () => {
  const webpage = deferred()
  const model = deferred()
  const { store, broker } = fixture({ fetchEvidence: () => webpage.promise, classify: () => model.promise })
  await broker.start()
  const submitted = await broker.submit(store.url_classification_candidates.entries[0])
  assert.equal(submitted.state, 'pending')
  assert.equal(broker.list().entries[0].state, 'pending')
  webpage.release(evidence())
  model.release(result())
  await broker.close()
  const job = broker.list().entries[0]
  assert.equal(job.state, 'suggested')
  assert.equal(job.fetch_state, 'success')
  assert.equal(job.model_state, 'suggested')
  assert.equal(broker.list().suggestions.length, 1)
  assert.equal(JSON.stringify(store).includes('Business software and accounting services.'), false)
  assert.equal(JSON.stringify(store).includes('text'), false)
})

test('a verdict resolved before either recheck is cancelled without fetching or inference', async () => {
  let fetches = 0
  let models = 0
  const { broker } = fixture({ recheck: async () => ({ categories: ['business'] }), fetchEvidence: async () => { fetches++; return evidence() }, classify: async () => { models++; return result() } })
  await broker.start()
  const { candidate_id, host } = broker.store.url_classification_candidates.entries[0]
  await broker.submit({ candidate_id, host })
  await broker.close()
  assert.equal(broker.list().entries[0].state, 'cancelled')
  assert.equal(broker.list().entries[0].cancellation_reason, 'verdict_changed')
  assert.equal(broker.store.url_classification_candidates.entries[0].state, 'resolved')
  assert.equal(fetches, 0)
  assert.equal(models, 0)
})

test('transient failures stop after two retries while invalid results are not retried', async () => {
  let transientCalls = 0
  const transient = fixture({
    fetchEvidence: async () => { transientCalls++; throw Object.assign(new Error('temporary outage'), { code: 'fetch_failed' }) },
  })
  await transient.broker.start()
  await transient.broker.submit(transient.store.url_classification_candidates.entries[0])
  await transient.broker.close()
  assert.equal(transientCalls, 3)
  assert.equal(transient.broker.list().entries[0].attempts, 3)
  assert.equal(transient.broker.list().entries[0].state, 'failed')
  assert.equal(transient.broker.list().entries[0].error_class, 'fetch_failed')

  let invalidCalls = 0
  const invalid = fixture({ classify: async () => { invalidCalls++; throw Object.assign(new Error('invalid classification response'), { code: 'invalid_response' }) } })
  await invalid.broker.start()
  await invalid.broker.submit(invalid.store.url_classification_candidates.entries[0])
  await invalid.broker.close()
  assert.equal(invalidCalls, 1)
  assert.equal(invalid.broker.list().entries[0].state, 'failed')
  assert.equal(invalid.broker.list().entries[0].error_class, 'invalid_response')
})

test('upstream HTTP 403 is terminal and does not consume model retries', async () => {
  let calls = 0
  const forbidden = fixture({ fetchEvidence: async () => { calls++; throw Object.assign(new Error('fetch_forbidden'), { code: 'fetch_forbidden' }) } })
  await forbidden.broker.start()
  await forbidden.broker.submit(forbidden.store.url_classification_candidates.entries[0])
  await forbidden.broker.close()
  assert.equal(calls, 1)
  assert.equal(forbidden.broker.list().entries[0].attempts, 1)
  assert.equal(forbidden.broker.list().entries[0].state, 'failed')
  assert.equal(forbidden.broker.list().entries[0].error_class, 'fetch_forbidden')
})

test('timeout-shaped client aborts are classified as timeouts', async () => {
  const timedOut = fixture({ classify: async () => { throw Object.assign(new Error('The operation timed out'), { name: 'TimeoutError', code: 23 }) } })
  await timedOut.broker.start()
  await timedOut.broker.submit(timedOut.store.url_classification_candidates.entries[0])
  await timedOut.broker.close()
  assert.equal(timedOut.broker.list().entries[0].attempts, 3)
  assert.equal(timedOut.broker.list().entries[0].error_class, 'timeout')
})

test('failed jobs retry through a linked job without rewriting terminal history', async () => {
  const failed = fixture({ fetchEvidence: async () => { throw Object.assign(new Error('too_large'), { code: 'too_large' }) } })
  await failed.broker.start()
  await failed.broker.submit(failed.store.url_classification_candidates.entries[0])
  await failed.broker.close()
  const original = failed.broker.list().entries[0]
  const originalJSON = JSON.stringify(original)

  const recovered = new URLClassificationBroker({
    store: failed.store, persist: async () => {}, recheck: async () => unknown,
    fetchEvidence: async () => evidence(), classify: async () => result(), sleep: async () => {}, schedule: (callback) => setImmediate(callback),
  })
  await recovered.start()
  const retried = await recovered.retry(original.job_id, { rationale: 'Retry after bounded remediation.', actor: 'test-admin' })
  assert.equal(retried.retry_of_job_id, original.job_id)
  assert.equal(retried.retry_rationale, 'Retry after bounded remediation.')
  assert.equal(retried.retry_requested_by, 'test-admin')
  await recovered.close()
  assert.equal(recovered.list().entries.length, 2)
  assert.equal(JSON.stringify(recovered.list().entries.find((entry) => entry.job_id === original.job_id)), originalJSON)
  assert.equal(recovered.list().entries.find((entry) => entry.job_id === retried.job_id).state, 'suggested')
})

test('identity and category calls are sequential and attach validated identity', async () => {
  const calls = []
  let categoryInput
  const staged = fixture({
    identifyProduct: async () => { calls.push('identity:start'); await Promise.resolve(); calls.push('identity:end'); return identity('core_product') },
    classify: async (input) => { calls.push('category:start'); categoryInput = input; await Promise.resolve(); calls.push('category:end'); return { ...result(), categories: ['ai_tools'], primary_category: 'ai_tools' } },
  })
  await staged.broker.start()
  await staged.broker.submit(staged.store.url_classification_candidates.entries[0])
  await staged.broker.close()
  assert.deepEqual(calls, ['identity:start', 'identity:end', 'category:start', 'category:end'])
  assert.equal(categoryInput.product_identity.ai_role, 'core_product')
  assert.equal(staged.broker.list().entries[0].identity_state, 'completed')
  assert.equal(staged.broker.list().suggestions[0].product_identity.ai_role, 'core_product')
  assert.deepEqual(staged.broker.list().suggestions[0].categories, ['ai_tools'])
})

test('integrated AI permits primary technology but unsupported ai_tools abstains', async () => {
  const technology = fixture({ identifyProduct: async () => identity('integrated_feature'), classify: async () => ({ ...result(), categories: ['technology'], primary_category: 'technology' }) })
  await technology.broker.start()
  await technology.broker.submit(technology.store.url_classification_candidates.entries[0])
  await technology.broker.close()
  assert.deepEqual(technology.broker.list().suggestions[0].categories, ['technology'])
  assert.equal(technology.broker.list().suggestions[0].product_identity.ai_role, 'integrated_feature')

  const unsupported = fixture({ identifyProduct: async () => identity('integrated_feature'), classify: async () => ({ ...result(), categories: ['ai_tools'], primary_category: 'ai_tools' }) })
  await unsupported.broker.start()
  await unsupported.broker.submit(unsupported.store.url_classification_candidates.entries[0])
  await unsupported.broker.close()
  const suggestion = unsupported.broker.list().suggestions[0]
  assert.equal(unsupported.broker.list().entries[0].state, 'abstained')
  assert.equal(suggestion.decision, 'abstain')
  assert.deepEqual(suggestion.categories, [])
  assert.equal(suggestion.primary_category, '')
  assert.equal(suggestion.confidence, 0)
  assert.equal(suggestion.abstention_reason, 'ai_centrality_not_supported')
  assert.equal(suggestion.publication_status, 'not_published')
})

test('unknown identity allows non-AI categories but invalid identity stops before category', async () => {
  const unknownIdentity = fixture({ identifyProduct: async () => identity('unknown'), classify: async () => ({ ...result(), categories: ['finance'], primary_category: 'finance' }) })
  await unknownIdentity.broker.start()
  await unknownIdentity.broker.submit(unknownIdentity.store.url_classification_candidates.entries[0])
  await unknownIdentity.broker.close()
  assert.deepEqual(unknownIdentity.broker.list().suggestions[0].categories, ['finance'])
  assert.equal(unknownIdentity.broker.list().entries[0].identity_state, 'unknown')

  let categoryCalls = 0
  const invalidIdentity = fixture({
    identifyProduct: async () => { throw Object.assign(new Error('invalid product identity'), { code: 'invalid_identity_response' }) },
    classify: async () => { categoryCalls++; return result() },
  })
  await invalidIdentity.broker.start()
  await invalidIdentity.broker.submit(invalidIdentity.store.url_classification_candidates.entries[0])
  await invalidIdentity.broker.close()
  assert.equal(categoryCalls, 0)
  assert.equal(invalidIdentity.broker.list().entries[0].state, 'failed')
  assert.equal(invalidIdentity.broker.list().entries[0].error_class, 'invalid_identity_response')
  assert.equal(invalidIdentity.broker.list().entries[0].identity_state, 'failed')
})

test('restart recovery requeues interrupted work without duplicating terminal suggestions', async () => {
  const running = fixture()
  running.store.url_classification_jobs = {
    revision: 1,
    entries: [{ job_id: 'job-running', candidate_id: 'candidate-public.example', host: 'public.example', state: 'analyzing', attempts: 1, analysis_revision: 1 }],
    suggestions: [],
  }
  await running.broker.start()
  assert.equal(running.broker.list().entries[0].state, 'pending')
  await running.broker.close()
  assert.equal(running.broker.list().suggestions.length, 1)

  const recovered = new URLClassificationBroker({
    store: running.store, persist: async () => {}, recheck: async () => unknown,
    fetchEvidence: async () => { throw new Error('terminal suggestion must not be fetched again') },
    classify: async () => result(), sleep: async () => {}, schedule: (callback) => setImmediate(callback),
  })
  await recovered.start()
  await recovered.close()
  assert.equal(recovered.list().entries.length, 1)
  assert.equal(recovered.list().suggestions.length, 1)
  assert.equal(recovered.list().entries[0].state, 'suggested')
})

test('broker independently rejects false evidence and non-actionable category suggestions', async () => {
  for (const classification of [
    { ...result(), categories: ['unknown'], primary_category: 'unknown' },
    { ...result(), evidence_content_sha256: 'b'.repeat(64) },
    { ...result(), analysis_mode: 'webpage_content', fetch_status: 'fetch_failed' },
  ]) {
    const { broker, store } = fixture({ classify: async () => classification })
    await broker.start()
    await broker.submit(store.url_classification_candidates.entries[0])
    await broker.close()
    assert.equal(broker.list().entries[0].state, 'failed')
    assert.equal(broker.list().entries[0].error_class, 'invalid_response')
    assert.equal(broker.list().suggestions.length, 0)
  }
})

test('queue capacity is bounded and two candidates run with at most two workers', async () => {
  const gates = [deferred(), deferred()]
  let active = 0
  let maximum = 0
  let calls = 0
  const store = { url_classification_candidates: { revision: 0, entries: [candidate('one.example'), candidate('two.example'), candidate('three.example')], associations: {} } }
  const broker = new URLClassificationBroker({
    store, persist: async () => {}, recheck: async () => unknown, maxPending: 2,
    fetchEvidence: async () => {
      active++; maximum = Math.max(maximum, active)
      const value = await gates[calls++].promise
      active--; return value
    },
    classify: async () => result(), sleep: async () => {}, schedule: (callback) => setImmediate(callback),
  })
  await broker.start()
  for (const entry of store.url_classification_candidates.entries.slice(0, 2)) await broker.submit(entry)
  await assert.rejects(() => broker.submit(store.url_classification_candidates.entries[2]), /pending job capacity reached/)
  for (let turn = 0; turn < 20 && calls < 2; turn++) await new Promise((resolve) => setImmediate(resolve))
  assert.equal(calls, 2)
  gates[0].release(evidence())
  gates[1].release(evidence())
  await broker.close()
  assert.equal(maximum, 2)
  assert.equal(broker.list().entries.length, 2)
})
