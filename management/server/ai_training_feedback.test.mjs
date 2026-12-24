import test from 'node:test'
import assert from 'node:assert/strict'
import { submitAIFeedback, changeAIFeedback, listAIFeedback, auditAIFeedback, exportAIFeedback } from './ai_training_feedback.mjs'

function fixture() {
  return { reviewed_url_classifications: { revision: 1, updated_at: 'source', entries: [{ id: 'rv-bet', host: 'bet.hkjc.com', categories: ['gambling'], comment: 'source', source: 'manual', status: 'approved', created_at: 'source', updated_at: 'source', revision: 1 }], audit: [], publication: { published_revision: 1, status: 'published', error_class: '', updated_at: 'source' } } }
}
const clock = () => '2026-12-25T00:00:00.000Z'

test('pending feedback is non-enforcing and excluded from export until approval', () => {
  const store = fixture(), operational = JSON.stringify(store.reviewed_url_classifications)
  const pending = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Confirmed by human review.' }, 'management-admin', clock)
  assert.equal(pending.status, 'pending')
  assert.equal(pending.feedback_kind, 'confirmation')
  assert.equal(pending.host, 'bet.hkjc.com')
  assert.equal(listAIFeedback(store).revision, 1)
  assert.equal(exportAIFeedback(store, clock).record_count, 0)
  assert.equal(JSON.stringify(store.reviewed_url_classifications), operational)
  const approved = changeAIFeedback(store, pending.id, 'approve', 'management-admin', clock)
  assert.equal(approved.status, 'approved')
  const exported = exportAIFeedback(store, clock)
  assert.equal(exported.record_count, 1)
  assert.equal(exported.dataset_revision, 1)
  assert.match(exported.body, /"record_type":"url_category_feedback"/)
  assert.doesNotMatch(exported.body, /endpoint_id|query_string|webpage_body|model_prompt/)
})

test('rejection and revocation preserve audit and correct dataset revisions', () => {
  const store = fixture()
  const first = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'Correction one.' }, 'management-admin', clock)
  changeAIFeedback(store, first.id, 'reject', 'management-admin', clock)
  assert.equal(listAIFeedback(store).dataset_revision, 0)
  const second = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'Correction one.' }, 'management-admin', clock)
  changeAIFeedback(store, second.id, 'approve', 'management-admin', clock)
  changeAIFeedback(store, second.id, 'revoke', 'management-admin', clock)
  assert.equal(exportAIFeedback(store, clock).record_count, 0)
  assert.equal(listAIFeedback(store).dataset_revision, 2)
  assert.deepEqual(auditAIFeedback(store).map((item) => item.action), ['revoked', 'approved', 'submitted', 'rejected', 'submitted'])
})

test('duplicates invalid input and invalid transitions are atomic', () => {
  const store = fixture(), input = { source_entry_id: 'rv-bet', corrected_categories: ['gambling'], rationale: 'Same label.' }
  const pending = submitAIFeedback(store, input)
  const before = JSON.stringify(listAIFeedback(store))
  assert.throws(() => submitAIFeedback(store, input), (error) => error.statusCode === 409)
  assert.equal(JSON.stringify(listAIFeedback(store)), before)
  for (const invalid of [{ source_entry_id: 'missing', corrected_categories: ['news'], rationale: 'Missing.' }, { source_entry_id: 'rv-bet', corrected_categories: ['unknown'], rationale: 'Unknown.' }, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: '   ' }, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'two\nlines' }]) assert.throws(() => submitAIFeedback(store, invalid))
  assert.throws(() => changeAIFeedback(store, pending.id, 'revoke'), (error) => error.statusCode === 409)
  assert.equal(JSON.stringify(listAIFeedback(store)), before)
})

test('serialized restart state is recovered without new mutations', () => {
  const store = fixture()
  const pending = submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['business'], rationale: 'Offline example.' })
  changeAIFeedback(store, pending.id, 'approve')
  const restored = JSON.parse(JSON.stringify(store))
  assert.deepEqual(listAIFeedback(restored), listAIFeedback(store))
  assert.deepEqual(auditAIFeedback(restored), auditAIFeedback(store))
  assert.equal(exportAIFeedback(restored, clock).body, exportAIFeedback(store, clock).body)
})

test('registry capacity fails without partial mutation', () => {
  const store = fixture()
  store.ai_training_feedback = { schema_version: 1, revision: 500, dataset_revision: 0, entries: Array.from({ length: 500 }, () => ({})), audit: Array.from({ length: 1500 }, () => ({})) }
  assert.throws(() => submitAIFeedback(store, { source_entry_id: 'rv-bet', corrected_categories: ['news'], rationale: 'Capacity.' }), (error) => error.statusCode === 413)
  assert.equal(store.ai_training_feedback.revision, 500)
  assert.equal(store.ai_training_feedback.dataset_revision, 0)
  assert.equal(store.ai_training_feedback.entries.length, 500)
  assert.equal(store.ai_training_feedback.audit.length, 1500)
})
