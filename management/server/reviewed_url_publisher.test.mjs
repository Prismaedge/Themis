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
  const store = approvedStore(), calls = [], publishedSnapshots = []
  const publisher = new ReviewedUrlPublisher({ env: { THEMIS_URL_VERDICT_TOKEN: 'provider-test-token' }, onPublished: async (_store, snapshot) => { publishedSnapshots.push(snapshot) }, fetcher: async (url, options) => {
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
  assert.equal(publishedSnapshots.length, 1)
  assert.equal(publishedSnapshots[0].entries[0].host, 'bet.hkjc.com')
})

test('provider failure retains approved data and start reconciles without crashing', async () => {
  const store = approvedStore()
  let refreshes = 0
  const publisher = new ReviewedUrlPublisher({ env: { THEMIS_URL_VERDICT_TOKEN: 'provider-test-token' }, onPublished: async () => { refreshes += 1 }, fetcher: async () => { throw new Error('network down') } })
  await assert.rejects(() => publisher.publish(store, async () => {}), /unavailable/)
  assert.equal(reviewedList(store).entries[0].status, 'approved')
  assert.equal(reviewedList(store).publication.status, 'failed')
  assert.equal(refreshes, 0)
  await publisher.start(store, async () => {})
  assert.equal(reviewedList(store).publication.status, 'failed')
  assert.equal(refreshes, 0)
})
