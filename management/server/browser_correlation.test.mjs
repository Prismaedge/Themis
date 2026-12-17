import test from 'node:test'
import assert from 'node:assert/strict'
import { correlateBrowserEvent, reconcileBrowserEventHistory, reconcileBrowserEvents } from './browser_correlation.mjs'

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

function promptAttempt(attemptID, occurredAt, state = 'pending') {
  const event = structuredClone(browserEvent)
  event.event_id = `browser:${attemptID}`
  event.occurred_at = occurredAt
  event.decision.id = `browser-decision:${attemptID}`
  event.decision.session_id = `browser:${attemptID}`
  Object.assign(event.decision.browser_evidence, {
    attempt_id: attemptID, artifact_id: `artifact:${attemptID}`, artifact_kind: 'prompt', content_sha256: 'abc', correlation_state: state,
  })
  return event
}

function promptNetwork(eventID = 'network-prompt', decisionID = 'network-decision-prompt', occurredAt = '2026-12-07T00:01:00Z') {
  return {
    event_id: eventID, endpoint_id: 'endpoint-1', occurred_at: occurredAt,
    decision: { id: decisionID, session_id: 'c_73b1766d95cc7985', attribution: { provider: 'Gemini' }, content_fingerprint: 'abc', findings: [] },
  }
}

test('Ask and resubmit select one primary observation and retain the earlier audit event', () => {
  const first = promptAttempt('attempt-first', '2026-12-07T00:00:00Z')
  const second = promptAttempt('attempt-second', '2026-12-07T00:00:30Z')
  const network = promptNetwork()
  const result = reconcileBrowserEvents([first, second], network)
  const states = new Map(result.filter((event) => event.decision.browser_evidence).map((event) => [event.decision.browser_evidence.attempt_id, event.decision.browser_evidence]))
  assert.equal(states.get('attempt-first').correlation_state, 'superseded')
  assert.equal(states.get('attempt-first').matched_event_id, 'network-prompt')
  assert.equal(states.get('attempt-first').matched_attempt_id, 'attempt-second')
  assert.equal(states.get('attempt-second').correlation_state, 'matched')
  assert.equal(states.get('attempt-second').matched_event_id, 'network-prompt')
  assert.equal(result.filter((event) => event.decision.browser_evidence?.correlation_state === 'matched').length, 1)
  assert.equal(result.length, 3)
})

test('late browser resubmission replaces the prior primary without duplicating the session', () => {
  const first = promptAttempt('attempt-first', '2026-12-07T00:00:00Z')
  const second = promptAttempt('attempt-second', '2026-12-07T00:00:30Z')
  const network = promptNetwork()
  const initial = reconcileBrowserEvents([first], network)
  const result = reconcileBrowserEvents(initial, second)
  assert.equal(result.find((event) => event.event_id === first.event_id).decision.browser_evidence.correlation_state, 'superseded')
  assert.equal(result.find((event) => event.event_id === second.event_id).decision.browser_evidence.correlation_state, 'matched')
})

test('startup history repair resolves old ambiguous Ask rows and preserves event order', () => {
  const first = promptAttempt('attempt-first', '2026-12-07T00:00:00Z', 'ambiguous')
  const second = promptAttempt('attempt-second', '2026-12-07T00:00:30Z', 'ambiguous')
  const network = promptNetwork()
  const input = [second, network, first]
  const result = reconcileBrowserEventHistory(input)
  assert.deepEqual(result.map((event) => event.event_id), input.map((event) => event.event_id))
  assert.equal(result.find((event) => event.event_id === first.event_id).decision.browser_evidence.correlation_state, 'superseded')
  assert.equal(result.find((event) => event.event_id === second.event_id).decision.browser_evidence.correlation_state, 'matched')
  assert.equal(input[0].decision.browser_evidence.correlation_state, 'ambiguous', 'input events must not be mutated')
})

test('multiple network decisions remain ambiguous even with repeated browser attempts', () => {
  const first = promptAttempt('attempt-first', '2026-12-07T00:00:00Z')
  const second = promptAttempt('attempt-second', '2026-12-07T00:00:30Z')
  const result = reconcileBrowserEventHistory([
    first, second, promptNetwork(), promptNetwork('network-other', 'network-decision-other', '2026-12-07T00:02:00Z'),
  ])
  for (const event of result.filter((item) => item.decision.browser_evidence)) {
    assert.equal(event.decision.browser_evidence.correlation_state, 'ambiguous')
  }
})

test('override receipts never become provider network primaries during history repair', () => {
  const browser = promptAttempt('attempt-first', '2026-12-07T00:00:00Z', 'matched')
  browser.decision.browser_evidence.matched_event_id = 'browser-override:attempt-first'
  const override = {
    ...promptNetwork('browser-override:attempt-first', 'browser-override-decision'),
    decision: {
      ...promptNetwork().decision,
      id: 'browser-override-decision', session_id: 'browser:attempt-first',
      policy_override: { policy_id: 'hkid-bulk-ask', reason_code: 'user_override' },
    },
  }
  const result = reconcileBrowserEventHistory([browser, override])
  assert.equal(result[0].decision.browser_evidence.correlation_state, 'unmatched')
  assert.equal(result[0].decision.browser_evidence.matched_event_id, '')
})


test('network events before browser capture are history rather than provider submission', () => {
  const browser = promptAttempt('attempt-chronology', '2026-12-07T00:01:00Z')
  browser.decision.browser_evidence.captured_at = '2026-12-07T00:01:00Z'
  const earlier = promptNetwork('network-history', 'network-decision-history', '2026-12-07T00:00:50Z')
  assert.equal(correlateBrowserEvent([earlier], browser).decision.browser_evidence.correlation_state, 'unmatched')
  const skewed = promptNetwork('network-skew', 'network-decision-skew', '2026-12-07T00:00:55Z')
  assert.equal(correlateBrowserEvent([skewed], browser).decision.browser_evidence.correlation_state, 'matched')
})

test('earlier history does not make the actual Ask network decision ambiguous', () => {
  const first = promptAttempt('attempt-first', '2026-12-07T00:00:10Z')
  const second = promptAttempt('attempt-second', '2026-12-07T00:00:20Z')
  first.decision.browser_evidence.captured_at = first.occurred_at
  second.decision.browser_evidence.captured_at = second.occurred_at
  const history = promptNetwork('network-history', 'network-decision-history', '2026-12-07T00:00:00Z')
  const actual = promptNetwork('network-actual', 'network-decision-actual', '2026-12-07T00:00:30Z')
  const result = reconcileBrowserEventHistory([first, history, second, actual])
  const firstResult = result.find((event) => event.event_id === first.event_id).decision.browser_evidence
  const secondResult = result.find((event) => event.event_id === second.event_id).decision.browser_evidence
  assert.equal(firstResult.correlation_state, 'superseded')
  assert.equal(firstResult.matched_event_id, 'network-actual')
  assert.equal(secondResult.correlation_state, 'matched')
  assert.equal(secondResult.matched_event_id, 'network-actual')
})
