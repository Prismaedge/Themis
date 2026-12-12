import test from 'node:test'
import assert from 'node:assert/strict'
import { buildBehavior, classificationFor, classificationsFor, intentFor } from './behavior.mjs'

function event({ id, provider, session, direction, at, text, findings = [], intent, transport = 'http', shadow = false }) {
  return {
    event_id: id, endpoint_id: 'WIN11-TEST', occurred_at: at, redacted_text: text,
    decision: {
      id: `source-${id}`, session_id: session, verdict: 'allow', transport, direction,
      attribution: { provider, service_name: provider, channel: transport === 'mcp' ? 'mcp' : 'web_browser', evidence: 'decoded_message', confidence: 1, shadow_ai: shadow },
      findings, coverage: { mediated: true, content_inspected: true }, intent,
    },
  }
}

const at = (minute) => new Date(Date.UTC(2026, 10, 25, 12, minute)).toISOString()

test('Copilot and Gemini behavior paths use only redacted metadata and explicit intent', () => {
  const events = [
    event({ id: 'gemini-request', provider: 'Gemini', session: 'gemini-session', direction: 'outbound', at: at(0), text: 'Confidential raw prompt body',
      intent: { label: 'Validate DLP controls', origin: 'declared' },
      findings: [{ source: 'presidio', kind: 'pii', rule_id: 'HKID', severity: 'high', action: 'observe', description: 'Raw finding text must not leave the API' }] }),
    event({ id: 'gemini-response', provider: 'Gemini', session: 'gemini-session', direction: 'inbound', at: at(1), text: '[HKID_REDACTED]',
      intent: { label: 'Validate DLP controls', origin: 'declared' },
      findings: [{ source: 'presidio', kind: 'pii', rule_id: 'HKID', severity: 'high', action: 'observe' }] }),
    event({ id: 'copilot-request', provider: 'Microsoft Copilot', session: 'copilot-session', direction: 'outbound', at: at(2), text: 'Another private prompt', transport: 'websocket', shadow: true }),
    event({ id: 'copilot-response', provider: 'Microsoft Copilot', session: 'copilot-session', direction: 'inbound', at: at(3), text: 'Redacted answer', transport: 'websocket',
      intent: { label: 'Research a topic', origin: 'inferred', confidence: 0.72 },
      findings: [{ source: 'presidio', kind: 'pii', rule_id: 'PERSON', severity: 'medium', action: 'observe' }] }),
  ]
  const result = buildBehavior(events)
  assert.equal(result.summary.sessions, 2)
  assert.equal(result.summary.sensitive_sessions, 2)
  assert.equal(result.summary.shadow_ai_sessions, 1)
  const outbound = result.flows.find((flow) => flow.destination === 'Gemini')
  assert.equal(outbound.intent, 'Validate DLP controls')
  assert.equal(outbound.intent_origin, 'declared')
  assert.equal(outbound.classification, 'Government IDs')
  assert.equal(outbound.session_count, 1)
  assert.deepEqual(outbound.session_refs[0], {
    id: 'gemini-session', endpoint_id: 'WIN11-TEST', endpoint_user: 'Unassigned', provider: 'Gemini', last_seen: at(0), intent_origin: 'declared', intent_confidence: 1,
  })
  const inbound = result.flows.find((flow) => flow.destination === 'Endpoint browser' && flow.providers.includes('Microsoft Copilot'))
  assert.equal(inbound.classification, 'Personal data')
  assert.equal(inbound.intent_origin, 'inferred')
  assert.equal(inbound.intent_confidence, 0.72)
  const serialized = JSON.stringify(result)
  assert.ok(!serialized.includes('Confidential raw prompt body'))
  assert.ok(!serialized.includes('Another private prompt'))
  assert.ok(!serialized.includes('[HKID_REDACTED]'))
  assert.ok(!serialized.includes('Raw finding text'))
  assert.ok(!('redacted_text' in result))
})

test('unknown intent is explicit and security-only findings are not sensitive data', () => {
  const result = buildBehavior([
    event({ id: 'injection', provider: 'Microsoft Copilot', session: 'security-session', direction: 'outbound', at: at(4), text: 'Redacted prompt', shadow: true,
      findings: [{ source: 'guardrail', kind: 'prompt_injection', severity: 'critical', action: 'observe' }] }),
  ])
  assert.equal(result.summary.unknown_intent_sessions, 1)
  assert.equal(result.summary.sensitive_sessions, 0)
  assert.equal(result.summary.flagged_sessions, 1)
  assert.equal(result.flows[0].intent, 'Unknown intent')
  assert.equal(result.flows[0].intent_origin, 'unknown')
  assert.equal(result.flows[0].classification, 'No sensitive data')
  assert.equal(result.flows[0].severity, 'critical')
  assert.equal(classificationFor({ source: 'ai_firewall', kind: 'credential_harvest' }), null)
  assert.equal(classificationFor({ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'AWS Access Key' }), 'Credentials & secrets')
})

test('explicit semantic data categories support multi-category leakage without confusing phishing', () => {
  const finding = {
    source: 'ai_guardrail', kind: 'possible_data_leakage', severity: 'high', action: 'observe',
    data_categories: ['customer_data', 'pii', 'financial_data'], sensitivity: 'restricted', movement_context: 'unapproved_external',
  }
  assert.deepEqual(classificationsFor(finding), ['Customer data', 'Personal data', 'Financial & payment data'])
  assert.deepEqual(classificationsFor({ source: 'ai_guardrail', kind: 'phishing', data_categories: [] }), [])
  const result = buildBehavior([event({ id: 'leakage', provider: 'Gemini', session: 'leakage-session', direction: 'outbound', at: at(5), text: 'Redacted customer export', findings: [finding] })])
  assert.equal(result.summary.sensitive_sessions, 1)
  assert.deepEqual(result.flows.map((flow) => flow.classification).sort(), ['Customer data', 'Financial & payment data', 'Personal data'])
})

test('filters and flow limits preserve distinct-session accounting', () => {
  const events = Array.from({ length: 30 }, (_, index) => event({
    id: `event-${index}`, provider: index % 2 ? 'Gemini' : 'Microsoft Copilot', session: `session-${index}`,
    direction: 'outbound', at: at(index), text: `Private body ${index}`,
    intent: { label: `Task ${index}`, origin: 'inferred', confidence: 0.5 },
  }))
  const filtered = buildBehavior(events, { provider: 'Gemini' })
  assert.equal(filtered.summary.sessions, 15)
  assert.ok(filtered.flows.every((flow) => flow.providers.every((provider) => provider === 'Gemini')))
  assert.equal(filtered.total_flows, 15)
  const limited = buildBehavior(events)
  assert.equal(limited.flows.length, 24)
  assert.equal(limited.total_flows, 30)
  assert.equal(limited.flows_limited, true)
  assert.equal(limited.summary.sessions, 30)
  assert.ok(!JSON.stringify(limited).includes('Private body'))
})

test('intent metadata is bounded and never defaults to a fabricated purpose', () => {
  assert.deepEqual(intentFor({}), { label: 'Unknown intent', origin: 'unknown', confidence: 0, basis: 'insufficient_metadata' })
  assert.deepEqual(intentFor({ intent: { label: '  \n  ', origin: 'declared' } }), { label: 'Unknown intent', origin: 'unknown', confidence: 0, basis: 'insufficient_metadata' })
  assert.equal(intentFor({ intent: { label: 'A'.repeat(200), origin: 'inferred', confidence: 8 } }).label.length, 80)
  assert.equal(intentFor({ intent: { label: 'Research', origin: 'inferred', confidence: 8 } }).confidence, 1)
  assert.deepEqual(intentFor({ intent: { label: 'Unclear intent', origin: 'inferred', confidence: 0.4, abstained: true } }), { label: 'Unknown intent', origin: 'unknown', confidence: 0, basis: 'model_abstained' })
})


test('balanced date/location context is excluded while strict context remains classified', () => {
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'DATE_TIME', severity: 'low' }), null)
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'LOCATION', severity: 'low' }), null)
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'DATE_TIME', severity: 'high' }), 'Other classified data')
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'LOCATION', severity: 'high' }), 'Other classified data')
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'PERSON', severity: 'medium' }), 'Personal data')
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'EMAIL_ADDRESS', severity: 'low' }), null)
  assert.equal(classificationFor({ source: 'presidio', kind: 'pii', rule_id: 'EMAIL_ADDRESS', severity: 'high' }), 'Contact details')
})
