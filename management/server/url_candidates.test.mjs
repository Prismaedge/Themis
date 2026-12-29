import test from 'node:test'
import assert from 'node:assert/strict'
import { listURLCandidates, recordUnknownCandidate } from './url_candidates.mjs'

test('verified unknown is host-only, deduplicated, and endpoint associations are bounded', () => {
  const store = {}
  const first = recordUnknownCandidate(store, { url: 'https://www.example.co.uk/path?private=1#fragment', endpointID: 'WIN11-A', providerVersion: 'v1' }, () => '2026-12-30T00:00:00Z')
  assert.equal(first.changed, true)
  assert.equal(first.candidate.host, 'www.example.co.uk')
  assert.equal(first.candidate.registrable_domain, 'example.co.uk')
  assert.equal(JSON.stringify(store).includes('private=1'), false)
  const second = recordUnknownCandidate(store, { url: 'https://www.example.co.uk/other', endpointID: 'WIN11-B', providerVersion: 'v1' })
  assert.equal(second.candidate.occurrence_count, 2)
  assert.equal(second.candidate.endpoint_count, 2)
  assert.equal(JSON.stringify(listURLCandidates(store)).includes('WIN11-A'), false)
})

test('private, local, credential-bearing, malformed, and IP destinations are excluded', () => {
  for (const url of ['http://127.0.0.1/', 'https://localhost/', 'https://user:pass@example.com/', 'https://service.internal/', 'not-a-url']) {
    const store = {}
    assert.equal(recordUnknownCandidate(store, { url, endpointID: 'WIN11-A', providerVersion: 'v1' }).candidate, null)
    assert.equal(store.url_classification_candidates, undefined)
  }
})

test('per-endpoint rate limiting prevents unbounded candidate churn', () => {
  const store = {}
  const input = { url: 'https://www.example.co.uk/', endpointID: 'WIN11-A', providerVersion: 'v1' }
  for (let index = 0; index < 60; index++) assert.equal(recordUnknownCandidate(store, input).changed, true)
  assert.equal(recordUnknownCandidate(store, input).candidate, null)
  assert.equal(listURLCandidates(store).entries[0].occurrence_count, 60)
})
