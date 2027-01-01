import test from 'node:test'
import assert from 'node:assert/strict'
import { projectReviewedURLLabel } from './reviewed_url_event_projection.mjs'

function fixture() {
  const event = {
    event_id: 'browser-navigation:test', occurred_at: '2027-01-01T11:07:29Z',
    decision: { host: 'www.workbuddy.ai', verdict: 'allow', destination_categories: ['unknown'], coverage: { mediated: false, content_inspected: false } },
  }
  const store = {
    reviewed_url_classifications: {
      revision: 11, entries: [{ id: 'rv-workbuddy', host: 'www.workbuddy.ai', categories: ['ai_tools'], status: 'approved', revision: 11, updated_at: '2027-01-01T10:51:25Z' }],
      publication: { published_revision: 9, status: 'failed', error_class: 'http_503', updated_at: '2027-01-01T10:52:10Z' },
    },
  }
  return { event, store }
}

test('original-unknown events receive only provider-confirmed reviewed labels without decision mutation', () => {
  const { event, store } = fixture()
  const before = JSON.stringify(event)
  assert.equal(projectReviewedURLLabel(event, store), event)
  store.reviewed_url_classifications.publication.published_revision = 11
  store.reviewed_url_classifications.publication.status = 'published'
  const projected = projectReviewedURLLabel(event, store)
  assert.notEqual(projected, event)
  assert.equal(projected.url_label.status, 'classified')
  assert.deepEqual(projected.url_label.categories, ['ai_tools'])
  assert.equal(projected.url_label.source, 'management_reviewed_registry')
  assert.equal(projected.url_label.provider, 'themis-reviewed')
  assert.equal(projected.url_label.provider_version, '11')
  assert.equal(JSON.stringify(projected.decision), JSON.stringify(event.decision))
  assert.equal(JSON.stringify(event), before)
})

test('older confirmed labels survive newer failure and non-unknown original evidence always wins', () => {
  const { event, store } = fixture()
  store.reviewed_url_classifications.entries[0].revision = 9
  const older = projectReviewedURLLabel(event, store)
  assert.deepEqual(older.url_label.categories, ['ai_tools'])
  const known = structuredClone(event)
  known.decision.destination_categories = ['business_productivity']
  assert.equal(projectReviewedURLLabel(known, store), known)
})
