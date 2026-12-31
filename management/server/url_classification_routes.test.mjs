import test from 'node:test'
import assert from 'node:assert/strict'
import { handleURLClassificationRequest } from './url_classification_routes.mjs'
import { reviewedList, reviewedSnapshot } from './reviewed_url_classifications.mjs'

const suggestionID = 'urs-11111111-1111-4111-8111-111111111111'
function fixture(options = {}) {
  const store = {
    url_classification_candidates: { revision: 1, entries: [{ candidate_id: 'urc-test', host: 'public.example', state: 'suggested' }], associations: { 'urc-test': ['PRIVATE-ENDPOINT'] } },
    url_classification_jobs: {
      revision: 1,
      entries: [{ job_id: 'urj-test', candidate_id: 'urc-test', host: 'public.example', state: 'suggested', fetch_state: 'success', model_state: 'suggested', attempts: 1, error_class: '', suggestion_id: suggestionID }],
      suggestions: [{
        schema_version: 'themis.url_classification_suggestion.v1', suggestion_id: suggestionID, job_id: 'urj-test', candidate_id: 'urc-test', host: 'public.example',
        categories: ['business'], primary_category: 'business', decision: 'suggest', confidence: 0.8, confidence_basis: 'model_reported_unvalidated',
        analysis_mode: 'webpage_content', fetch_status: 'success', final_url: 'https://public.example/', content_language: 'en', content_truncated: false,
        evidence_content_sha256: 'a'.repeat(64), extraction_version: 'static-html-v1', taxonomy_version: 'tax-v1', skill_id: 'url.classification', skill_version: 'v1',
        model_version: 'qwen-test', adapter_version: '', status: 'suggested', reviewer: '', rationale: '', reviewed_entry_id: '', reviewed_at: '', created_at: '2026-12-30T00:00:00.000Z',
      }],
    },
  }
  const published = []
  const context = {
    store, persist: async () => {}, recheck: async () => ({ categories: ['unknown'] }),
    publisher: { publish: async (current) => { const snapshot = reviewedSnapshot(current); published.push(snapshot); return snapshot } },
    body: async () => ({}), json: () => {}, ...options,
  }
  return { context, store, published }
}

async function call(context, method, pathname, input) {
  let result
  const handled = await handleURLClassificationRequest({ method }, {}, new URL(pathname, 'http://management'), {
    ...context, body: async () => input, json: (_res, status, payload) => { result = { status, payload } },
  })
  assert.equal(handled, true)
  return result
}

test('blank review rationale is rejected before any review state changes', async () => {
  for (const action of ['reject', 'approve']) {
    for (const rationale of [undefined, '', '   ']) {
      const { context, store, published } = fixture()
      const before = JSON.stringify(store)
      const response = await call(context, 'PATCH', `/api/url-classification/suggestions/${suggestionID}`, { action, ...(rationale === undefined ? {} : { rationale }) })
      assert.equal(response.status, 400)
      assert.equal(response.payload.error, 'review rationale is required')
      assert.equal(JSON.stringify(store), before)
      assert.equal(published.length, 0)
    }
  }
})

test('rejection is audited but never publishes an operational verdict', async () => {
  const { context, store, published } = fixture()
  const response = await call(context, 'PATCH', `/api/url-classification/suggestions/${suggestionID}`, { action: 'reject', rationale: 'Human rejected the synthetic fixture.' })
  assert.equal(response.status, 200)
  assert.equal(response.payload.status, 'rejected')
  assert.equal(response.payload.publication_status, 'not_published')
  assert.equal(response.payload.rationale, 'Human rejected the synthetic fixture.')
  assert.equal(store.url_classification_jobs.entries[0].state, 'rejected')
  assert.equal(published.length, 0)
  assert.equal(reviewedList(store).revision, 0)
  assert.equal(reviewedList(store).entries.length, 0)
})

test('approval alone publishes one AI-origin reviewed revision with reviewer corrections', async () => {
  const { context, store, published } = fixture()
  const response = await call(context, 'PATCH', `/api/url-classification/suggestions/${suggestionID}`, {
    action: 'approve', corrected_categories: ['adult_content'], rationale: 'Human verified synthetic fixture evidence.',
  })
  assert.equal(response.status, 200, JSON.stringify(response.payload))
  assert.equal(response.payload.status, 'approved')
  assert.equal(response.payload.publication_status, 'published')
  assert.equal(response.payload.reviewer, 'management-admin')
  assert.equal(response.payload.rationale, 'Human verified synthetic fixture evidence.')
  assert.equal(published.length, 1)
  assert.equal(published[0].revision, 1)
  assert.deepEqual(published[0].entries, [{ host: 'public.example', categories: ['adult_content'] }])
  const entry = reviewedList(store).entries[0]
  assert.equal(entry.source, 'approved_ai')
  assert.equal(entry.suggestion_id, suggestionID)
  assert.equal(store.url_classification_jobs.entries[0].state, 'approved')
  assert.equal(store.url_classification_candidates.entries[0].state, 'resolved')
})

test('provider publication failure remains visible without rolling back human approval', async () => {
  const { context, store } = fixture({ publisher: { publish: async () => { throw Object.assign(new Error('provider unavailable'), { statusCode: 503 }) } } })
  const response = await call(context, 'PATCH', `/api/url-classification/suggestions/${suggestionID}`, { action: 'approve', rationale: 'Human verified before provider failure.' })
  assert.equal(response.status, 503)
  assert.equal(store.url_classification_jobs.suggestions[0].status, 'approved')
  assert.equal(store.url_classification_jobs.suggestions[0].publication_status, 'failed')
  assert.equal(reviewedList(store).revision, 1)
})

test('abstention and changed current verdicts cannot publish', async () => {
  const abstained = fixture()
  abstained.store.url_classification_jobs.suggestions[0].status = 'abstained'
  abstained.store.url_classification_jobs.suggestions[0].decision = 'abstain'
  const abstention = await call(abstained.context, 'PATCH', `/api/url-classification/suggestions/${suggestionID}`, { action: 'approve', rationale: 'Human attempted to review an abstention.' })
  assert.equal(abstention.status, 400)
  assert.equal(abstained.published.length, 0)

  const changed = fixture({ recheck: async () => ({ categories: ['business'] }) })
  const response = await call(changed.context, 'PATCH', `/api/url-classification/suggestions/${suggestionID}`, { action: 'approve', rationale: 'Human verified the destination changed.' })
  assert.equal(response.status, 409)
  assert.equal(changed.published.length, 0)
  assert.equal(reviewedList(changed.store).entries.length, 0)
})

test('failed job retry requires an audited non-empty rationale', async () => {
  const jobID = 'urj-22222222-2222-4222-8222-222222222222'
  let received
  const { context, store } = fixture({ retryJob: async (id, input) => {
    received = { id, input }
    return { job_id: 'urj-33333333-3333-4333-8333-333333333333', state: 'pending', retry_of_job_id: id }
  } })
  const before = JSON.stringify(store)
  const blank = await call(context, 'POST', `/api/url-classification/jobs/${jobID}/retry`, { rationale: '   ' })
  assert.equal(blank.status, 400)
  assert.equal(received, undefined)
  assert.equal(JSON.stringify(store), before)
  const response = await call(context, 'POST', `/api/url-classification/jobs/${jobID}/retry`, { rationale: 'Retry after remediation.' })
  assert.equal(response.status, 202)
  assert.deepEqual(received, { id: jobID, input: { rationale: 'Retry after remediation.', actor: 'management-admin' } })
})

test('candidate and job APIs expose review state without endpoint associations', async () => {
  const { context } = fixture()
  const candidates = await call(context, 'GET', '/api/url-classification/candidates')
  const jobs = await call(context, 'GET', '/api/url-classification/jobs')
  const suggestions = await call(context, 'GET', '/api/url-classification/suggestions')
  assert.equal(candidates.payload.entries[0].host, 'public.example')
  assert.equal(jobs.payload.entries[0].fetch_state, 'success')
  assert.equal(suggestions.payload.suggestions[0].suggestion_id, suggestionID)
  for (const response of [candidates, jobs, suggestions]) assert.equal(JSON.stringify(response).includes('PRIVATE-ENDPOINT'), false)
})


test('runtime status is read-only and never mutates candidate or job state', async () => {
  const status = {
    collection: { enabled: false, allowlisted_endpoints: 0 }, worker: { enabled: false },
    evidence: { enabled: false, status: 'disabled' }, model: { configured: false, model_version: '', endpoint_protocol: '' },
    jobs: { pending: 0, active: 0, queued: 0, workers: 2, max_pending: 1000, last_error_class: '' },
  }
  const { context, store } = fixture({ runtimeStatus: () => status })
  const before = JSON.stringify(store)
  const response = await call(context, 'GET', '/api/url-classification/status')
  assert.equal(response.status, 200)
  assert.deepEqual(response.payload, status)
  assert.equal(JSON.stringify(store), before)
})
