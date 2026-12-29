import test from 'node:test'
import assert from 'node:assert/strict'
import { completeLabel, eligibleLabelHost, failedLabel, notApplicableLabel, pendingLabel } from './url_label_enrichment_state.mjs'

const event = () => ({
  event_id: 'evt-mediated', endpoint_id: 'WIN11-TEST', occurred_at: '2026-12-29T00:00:00Z',
  decision: { host: 'gemini.google.com', verdict: 'allow', coverage: { mediated: true, content_inspected: false }, findings: [] },
})

test('pending and completed enrichment preserve the original decision and event identity', () => {
  const original = event()
  const before = JSON.stringify(original.decision)
  const pending = pendingLabel(original, '2026-12-29T00:01:00Z')
  assert.equal(pending.url_label.status, 'pending')
  assert.equal(JSON.stringify(pending.decision), before)
  const completed = completeLabel(pending, {
    provider: 'test-provider', provider_version: 'v1', categories: ['business'], confidence: 0.8,
    expires_at: '2026-12-29T00:16:00Z', observed_at: '2026-12-29T00:01:01Z',
  }, '2026-12-29T00:01:02Z')
  assert.equal(completed.url_label.status, 'classified')
  assert.deepEqual(completed.url_label.categories, ['business'])
  assert.equal(completed.event_id, original.event_id)
  assert.equal(JSON.stringify(completed.decision), before)
})

test('unknown, unavailable, and not-applicable states remain distinct', () => {
  const pending = pendingLabel(event(), '2026-12-29T00:01:00Z')
  assert.equal(completeLabel(pending, { categories: ['unknown'], provider: 'p', provider_version: '1', confidence: 0, expires_at: '2026-12-29T00:16:00Z' }, '2026-12-29T00:01:02Z').url_label.status, 'unknown')
  assert.equal(failedLabel(pending, 'provider_unavailable', '2026-12-29T00:02:00Z').url_label.status, 'unavailable')
  assert.equal(notApplicableLabel(pending, 'invalid_destination', '2026-12-29T00:02:00Z').url_label.status, 'not_applicable')
})

test('eligibility is mediated, host-only, public, and free of original categories', () => {
  assert.equal(eligibleLabelHost(event()), 'gemini.google.com')
  const original = event()
  original.decision.destination_categories = ['business']
  assert.equal(eligibleLabelHost(original), '')
  const privateHost = event()
  privateHost.decision.host = '127.0.0.1'
  assert.equal(eligibleLabelHost(privateHost), '')
  const unmediated = event()
  unmediated.decision.coverage.mediated = false
  assert.equal(eligibleLabelHost(unmediated), '')
  const terminal = event()
  terminal.url_label = { status: 'classified', categories: ['business'] }
  assert.equal(eligibleLabelHost(terminal), '')
})

test('pending restart records remain eligible and preserve their attempt budget', () => {
  const pending = pendingLabel(event(), '2026-12-29T00:01:00Z')
  pending.url_label.attempts = 2
  assert.equal(eligibleLabelHost(pending), 'gemini.google.com')
  assert.equal(pendingLabel(pending, '2026-12-29T00:03:00Z'), pending)
  assert.equal(pending.url_label.attempts, 2)
})
