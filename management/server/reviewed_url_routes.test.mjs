import test from 'node:test'
import assert from 'node:assert/strict'
import { handleReviewedURLRequest } from './reviewed_url_routes.mjs'
import { reviewedList, reviewedSnapshot, submitReviewed, changeReviewed } from './reviewed_url_classifications.mjs'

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

test('reconcile synchronizes failed AI suggestion labels only after provider confirmation', async () => {
  const context = fixture()
  const workbuddy = submitReviewed(context.store, { url: 'https://www.workbuddy.ai/', categories: ['ai_tools'], suggestion_id: 'urs-11111111-1111-4111-8111-111111111111' }, 'management-admin', 'approved_ai')
  changeReviewed(context.store, workbuddy.id, 'approve', {}, 'management-admin')
  const google = submitReviewed(context.store, { url: 'https://www.google.com/', categories: ['search_engines'], suggestion_id: 'urs-22222222-2222-4222-8222-222222222222' }, 'management-admin', 'approved_ai')
  changeReviewed(context.store, google.id, 'approve', {}, 'management-admin')
  const revision = reviewedSnapshot(context.store).revision
  context.store.url_classification_jobs = { suggestions: [
    { suggestion_id: 'urs-11111111-1111-4111-8111-111111111111', status: 'approved', publication_status: 'failed', reviewed_entry_id: workbuddy.id },
    { suggestion_id: 'urs-22222222-2222-4222-8222-222222222222', status: 'approved', publication_status: 'failed', reviewed_entry_id: google.id },
    { suggestion_id: 'urs-unrelated', status: 'approved', publication_status: 'failed', reviewed_entry_id: 'rv-missing' },
    { suggestion_id: 'urs-pending', status: 'suggested', publication_status: 'not_published', reviewed_entry_id: '' },
  ] }
  const response = await call(context, 'POST', '/api/reviewed-url-classifications/reconcile')
  assert.equal(response.status, 200)
  assert.equal(reviewedSnapshot(context.store).revision, revision)
  assert.deepEqual(context.store.url_classification_jobs.suggestions.map((item) => item.publication_status), ['published', 'published', 'failed', 'not_published'])

  const failed = fixture(async () => { throw Object.assign(new Error('provider unavailable'), { statusCode: 503 }) })
  failed.store = structuredClone(context.store)
  for (const item of failed.store.url_classification_jobs.suggestions.slice(0, 2)) item.publication_status = 'failed'
  const failure = await call(failed, 'POST', '/api/reviewed-url-classifications/reconcile')
  assert.equal(failure.status, 503)
  assert.deepEqual(failed.store.url_classification_jobs.suggestions.slice(0, 2).map((item) => item.publication_status), ['failed', 'failed'])
})
