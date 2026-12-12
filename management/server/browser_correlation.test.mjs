import test from 'node:test'
import assert from 'node:assert/strict'
import { correlateBrowserEvent, reconcileBrowserEvents } from './browser_correlation.mjs'

const browserEvent = {
  event_id: 'browser-1', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:00:00Z',
  decision: {
    id: 'browser-decision-1', session_id: 'browser:attempt-1', attribution: { provider: 'Gemini' }, findings: [],
    browser_evidence: { attempt_id: 'attempt-1', artifact_id: 'artifact-1', artifact_kind: 'attachment', content_sha256: 'abc', correlation_state: 'pending', coverage: 'full' },
  },
}

test('one exact attachment match joins network primary without duplication', () => {
  const network = {
    event_id: 'network-1', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:01:00Z',
    decision: { id: 'network-decision-1', session_id: 'c_73b1766d95cc7985', attribution: { provider: 'Gemini' }, findings: [{ source: 'pipelock', attachment: { sha256: 'abc' } }] },
  }
  const result = correlateBrowserEvent([network], structuredClone(browserEvent))
  assert.equal(result.decision.browser_evidence.correlation_state, 'matched')
  assert.equal(result.decision.browser_evidence.matched_event_id, 'network-1')
})

test('same content to another provider remains unmatched', () => {
  const other = { event_id: 'network-other', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:01:00Z', decision: { attribution: { provider: 'Microsoft Copilot' }, findings: [{ attachment: { sha256: 'abc' } }] } }
  const result = correlateBrowserEvent([other], structuredClone(browserEvent))
  assert.equal(result.decision.browser_evidence.correlation_state, 'unmatched')
})

function networkEvent(overrides = {}) {
  return {
    event_id: 'network-1', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:01:00Z',
    decision: { id: 'network-decision-1', session_id: 'c_73b1766d95cc7985', attribution: { provider: 'Gemini' }, findings: [{ source: 'pipelock', attachment: { sha256: 'abc' } }] },
    ...overrides,
  }
}

test('later network evidence updates the existing browser observation once', () => {
  const events = reconcileBrowserEvents([structuredClone(browserEvent)], networkEvent())
  assert.equal(events.length, 2)
  assert.equal(events[0].decision.browser_evidence.correlation_state, 'matched')
  assert.equal(events[0].decision.browser_evidence.matched_event_id, 'network-1')
})

test('different users are not correlated', () => {
  const network = networkEvent({ endpoint_user: 'user-a' })
  const browser = { ...structuredClone(browserEvent), endpoint_user: 'user-b' }
  const result = correlateBrowserEvent([network], browser)
  assert.equal(result.decision.browser_evidence.correlation_state, 'unmatched')
})

test('different network decisions with identical content are ambiguous', () => {
  const first = networkEvent()
  const second = networkEvent({ event_id: 'network-2', decision: { ...networkEvent().decision, id: 'network-decision-2' } })
  const result = correlateBrowserEvent([first, second], structuredClone(browserEvent))
  assert.equal(result.decision.browser_evidence.correlation_state, 'ambiguous')
})

test('duplicate delivery of one network decision is not ambiguous', () => {
  const first = networkEvent()
  const duplicate = networkEvent({ event_id: 'network-duplicate' })
  const result = correlateBrowserEvent([first, duplicate], structuredClone(browserEvent))
  assert.equal(result.decision.browser_evidence.correlation_state, 'matched')
  assert.equal(result.decision.browser_evidence.matched_event_id, 'network-duplicate')
})

test('changed prompt fingerprint remains unmatched', () => {
  const browser = structuredClone(browserEvent)
  browser.decision.browser_evidence.artifact_kind = 'prompt'
  const network = networkEvent({ decision: { ...networkEvent().decision, content_fingerprint: 'different', findings: [] } })
  const result = correlateBrowserEvent([network], browser)
  assert.equal(result.decision.browser_evidence.correlation_state, 'unmatched')
})

test('registered hostname and gateway IP aliases correlate one exact artifact', () => {
  const browser = { ...structuredClone(browserEvent), endpoint_id: 'NGHKPC1002' }
  const network = networkEvent({ endpoint_id: '10.128.1.100' })
  const endpoints = [{ id: 'NGHKPC1002', hostname: 'NGHKPC1002', ip_addresses: ['10.128.1.100'], user: 'CONTOSO\\alex' }]
  const result = correlateBrowserEvent([network], browser, endpoints)
  assert.equal(result.decision.browser_evidence.correlation_state, 'matched')
  assert.equal(result.decision.browser_evidence.matched_event_id, 'network-1')
})

test('a shared user without a registered endpoint alias remains unmatched', () => {
  const browser = { ...structuredClone(browserEvent), endpoint_id: 'HOST-A', endpoint_user: 'CONTOSO\\alex' }
  const network = networkEvent({ endpoint_id: '10.128.1.100', endpoint_user: 'CONTOSO\\alex' })
  const result = correlateBrowserEvent([network], browser, [])
  assert.equal(result.decision.browser_evidence.correlation_state, 'unmatched')
})
