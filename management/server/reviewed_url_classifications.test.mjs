import test from 'node:test'
import assert from 'node:assert/strict'
import { changeReviewed, importReviewed, reviewedList, reviewedSnapshot, submitReviewed } from './reviewed_url_classifications.mjs'

test('pending entries publish only after approval and revoke removes them', () => {
  const store = {}
  const entry = submitReviewed(store, { url: 'https://bet.hkjc.com/zh/?private=1', categories: ['gambling'], comment: 'HKJC review' })
  assert.equal(entry.host, 'bet.hkjc.com')
  assert.equal(entry.status, 'pending')
  assert.deepEqual(reviewedSnapshot(store), { revision: 0, entries: [] })
  assert.equal(JSON.stringify(store).includes('private=1'), false)
  changeReviewed(store, entry.id, 'approve')
  assert.deepEqual(reviewedSnapshot(store), { revision: 1, entries: [{ host: 'bet.hkjc.com', categories: ['gambling'] }] })
  changeReviewed(store, entry.id, 'revoke')
  assert.deepEqual(reviewedSnapshot(store), { revision: 2, entries: [] })
  assert.deepEqual(reviewedList(store).audit.map((item) => item.action), ['submitted', 'approved', 'revoked'])
  assert.ok(reviewedList(store).audit.every((item) => item.actor === 'management-admin'))
})

test('CSV import is atomic and rejects active duplicates and row errors', () => {
  const store = {}
  const result = importReviewed(store, 'url,categories,comment\nhttps://one.example/,news,One\nhttps://two.example/,business|news,Two')
  assert.equal(result.imported, 2)
  assert.equal(reviewedList(store).entries.length, 2)
  assert.throws(() => importReviewed(store, 'url,categories,comment\nhttps://three.example/,news,Three\nhttps://bad/,not-a-label,Bad'), /row 3/)
  assert.equal(reviewedList(store).entries.length, 2)
  assert.throws(() => importReviewed(store, 'url,categories,comment\nhttps://one.example/,business,Duplicate'), /already exists/)
  assert.equal(reviewedSnapshot(store).revision, 0)
})

test('pending edits do not publish and approved entries cannot be edited silently', () => {
  const store = {}
  const entry = submitReviewed(store, { url: 'https://example.com/', categories: ['news'] })
  changeReviewed(store, entry.id, 'edit', { categories: ['business', 'news'], comment: 'Corrected' })
  assert.deepEqual(reviewedList(store).entries[0].categories, ['business', 'news'])
  assert.equal(reviewedSnapshot(store).revision, 0)
  changeReviewed(store, entry.id, 'approve')
  assert.throws(() => changeReviewed(store, entry.id, 'edit', { categories: ['finance'] }), /pending/)
})
