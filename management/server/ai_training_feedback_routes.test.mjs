import test from 'node:test'
import assert from 'node:assert/strict'
import { handleAIFeedbackRequest } from './ai_training_feedback_routes.mjs'

function fixture() {
  const context = { store: { reviewed_url_classifications: { entries: [{ id: 'rv-bet', host: 'bet.hkjc.com', categories: ['gambling'], revision: 1, status: 'approved' }] } }, persists: 0 }
  context.persist = async () => { context.persists++ }
  return context
}

async function call(context, method, pathname, input) {
  let result
  const handled = await handleAIFeedbackRequest({ method }, {}, new URL(pathname, 'http://management'), {
    store: context.store, persist: context.persist, body: async () => input,
    json: (_res, status, payload) => { result = { status, payload } },
    ndjson: (_res, body, filename) => { result = { status: 200, ndjson: { body, filename, ...JSON.parse(body.split('\n')[0]) } } },
  })
  if (!handled) return { handled: false }
  assert.equal(handled, true)
  return { handled: true, ...result }
}

test('feedback routes persist decisions and keep pending records out of NDJSON export', async () => {
  const context = fixture()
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
})

test('route errors preserve state and unmatched paths are not handled', async () => {
  const context = fixture()
  const submitted = await call(context, 'POST', '/api/ai-training-feedback', { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Confirmed.' })
  assert.equal((await call(context, 'POST', '/api/ai-training-feedback', { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Confirmed.' })).status, 409)
  assert.equal((await call(context, 'PATCH', `/api/ai-training-feedback/${submitted.payload.id}`, { action: 'invalid' })).status, 400)
  assert.equal((await call(context, 'PATCH', `/api/ai-training-feedback/${submitted.payload.id}`, { action: 'revoke' })).status, 409)
  assert.equal((await call(context, 'PATCH', '/api/ai-training-feedback/tf-00000000-0000-4000-8000-000000000000', { action: 'approve' })).status, 404)
  assert.equal((await call(context, 'GET', '/api/other')).handled, false)
  assert.equal((await call(context, 'GET', '/api/ai-training-feedback-other')).handled, false)
  assert.equal(context.persists, 1)
})

test('export capacity errors return bounded JSON without a partial NDJSON response', async () => {
  const context = fixture()
  context.store.ai_training_feedback = { schema_version: 1, revision: 500, dataset_revision: 500, entries: Array.from({ length: 500 }, (_, index) => ({ id: `tf-${String(index).padStart(4, '0')}`, host: 'feedback.example', previous_categories: ['business'], corrected_categories: ['news'], feedback_kind: 'correction', rationale: 'x'.repeat(20000), source_entry_id: 'rv-bet', source_revision: 1, decision_actor: 'management-admin', decided_at: '2026-12-25T00:00:00.000Z', created_revision: index + 1, decision_revision: index + 1, status: 'approved', created_at: '2026-12-25T00:00:00.000Z' })), audit: [] }
  const response = await call(context, 'GET', '/api/ai-training-feedback/export')
  assert.equal(response.status, 413)
  assert.match(response.payload.error, /4 MiB/)
  assert.equal(response.ndjson, undefined)
  assert.equal(context.persists, 0)
})
