import test from 'node:test'
import assert from 'node:assert/strict'
import { buildSessions } from './sessions.mjs'

function message(id, session, direction, at, text = 'Redacted message') {
  return {
    event_id: `evt-${id}`, endpoint_id: '10.128.1.194', occurred_at: at, redacted_text: text,
    decision: { id, session_id: session, verdict: 'allow', transport: 'websocket', direction,
      attribution: { provider: 'Microsoft Copilot', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 },
      findings: [{ source: 'guardrail', kind: 'prompt_injection', severity: 'high', action: 'observe', description: 'Content withheld' }] },
  }
}

test('sessions contain only redacted decoded messages, not connection telemetry', () => {
  const telemetry = message('connect', '10.128.1.194', 'outbound', '2020-01-01T01:00:00Z')
  delete telemetry.redacted_text
  const otherEndpoint = message('other-endpoint', 'copilot:one', 'outbound', '2020-01-01T01:00:04Z')
  otherEndpoint.endpoint_id = '10.128.1.195'
  const sessions = buildSessions([
    telemetry,
    message('request', 'copilot:one', 'outbound', '2020-01-01T01:00:00Z', 'A redacted prompt'),
    message('partial', 'copilot:one', 'inbound', '2020-01-01T01:00:02Z', 'Part'),
    message('partial', 'copilot:one', 'inbound', '2020-01-01T01:00:03Z', 'Complete redacted response'),
    otherEndpoint,
  ])
  assert.equal(sessions.length, 2)
  const session = sessions.find((item) => item.endpoint_id === '10.128.1.194')
  assert.equal(session.message_count, 2)
  assert.equal(session.messages[1].content, 'Complete redacted response')
  assert.equal(session.finding_count, 1)
  assert.equal(session.duration_seconds, 3)
  assert.equal(session.status, 'closed')
  assert.equal(session.transports[0], 'websocket')
  assert.equal(session.behavior.intent.label, 'Unknown intent')
  assert.equal(session.behavior.intent.origin, 'unknown')
  assert.equal(session.behavior.classifications[0].label, 'No sensitive data')
  assert.equal(session.behavior.content, 'redacted')
  assert.equal(session.behavior.coverage, 'observed_messages_only')
  assert.deepEqual(session.behavior.destinations.sort(), ['Endpoint browser', 'Microsoft Copilot'])
})

test('session evidence preserves declared purpose, classifications, and policy version without exposing content in behavior metadata', () => {
  const request = message('request-intent', 'copilot:intent', 'outbound', '2020-01-01T01:00:00Z', 'Private redacted request')
  request.policy_hash = 'sha256:policy-v3'
  request.decision.intent = { label: 'Validate DLP controls', origin: 'declared' }
  request.decision.findings = [{ source: 'presidio', kind: 'pii', rule_id: 'HKID', severity: 'high', action: 'observe', description: 'Sensitive finding detail', confidence: 0.93, attack_mappings: [{ framework: 'mitre_attack', technique_id: 'T1048', mapping_origin: 'pipelock_scanner_map' }] }]
  const session = buildSessions([request])[0]
  assert.equal(session.behavior.intent.label, 'Validate DLP controls')
  assert.equal(session.behavior.intent.origin, 'declared')
  assert.equal(session.behavior.classifications[0].label, 'Government IDs')
  assert.deepEqual(session.behavior.classifications[0].detectors, ['presidio'])
  assert.deepEqual(session.behavior.policy_versions, ['sha256:policy-v3'])
  assert.equal(session.findings[0].confidence, 0.93)
  assert.equal(session.findings[0].attack_mappings[0].technique_id, 'T1048')
  assert.equal(session.findings[0].attack_mappings[0].mapping_origin, 'pipelock_scanner_map')
  assert.equal(session.messages[0].content, 'Private redacted request')
  assert.ok(!JSON.stringify(session.behavior).includes('Private redacted request'))
  assert.ok(!JSON.stringify(session.behavior).includes('Sensitive finding detail'))
})


test('session findings retain safe semantic categories, movement, confidence basis, and policy version', () => {
  const request = message('request-sensitive', 'copilot:sensitive', 'outbound', '2020-01-01T01:00:00Z', 'Redacted customer health export')
  request.decision.findings = [{
    source: 'ai_guardrail', kind: 'possible_data_leakage', rule_id: 'THEMIS-SHADOW-V1:possible_data_leakage',
    severity: 'high', action: 'observe', description: 'Possible leakage; investigate', confidence: 0.91,
    data_categories: ['customer_data', 'phi'], sensitivity: 'restricted', movement_context: 'unapproved_external',
    confidence_basis: 'model_self_reported_with_detector_metadata_uncalibrated', policy_version: 'THEMIS-SHADOW-V1',
  }]
  const session = buildSessions([request])[0]
  assert.deepEqual(session.behavior.classifications.map((item) => item.label), ['Customer data', 'Health data'])
  assert.deepEqual(session.behavior.classifications.map((item) => item.detectors), [['ai_guardrail'], ['ai_guardrail']])
  assert.deepEqual(session.findings[0].data_categories, ['customer_data', 'phi'])
  assert.equal(session.findings[0].movement_context, 'unapproved_external')
  assert.equal(session.findings[0].confidence_basis, 'model_self_reported_with_detector_metadata_uncalibrated')
  assert.equal(session.findings[0].policy_version, 'THEMIS-SHADOW-V1')
  assert.ok(!JSON.stringify(session.behavior).includes('Redacted customer health export'))
})

test('analyzer availability warnings are separated from security finding counts', () => {
  const request = message('request-warning', 'copilot:warning', 'outbound', '2020-01-01T01:00:00Z', 'Redacted request')
  request.decision.findings.push({ source: 'ai_guardrail', kind: 'analyzer_unavailable', severity: 'low', action: 'observe', description: 'Analyzer did not complete' })
  const session = buildSessions([request])[0]
  assert.equal(session.finding_count, 1)
  assert.equal(session.analysis_warnings.length, 1)
  assert.equal(session.analysis_warnings[0].kind, 'analyzer_unavailable')
  assert.equal(session.behavior.classifications[0].label, 'No sensitive data')
})
