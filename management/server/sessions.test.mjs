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

test('session findings preserve sanitized attachment evidence', () => {
  const request = message('request-attachment', 'copilot:attachment', 'outbound', '2020-01-01T01:00:00Z', 'Redacted attachment prompt')
  const evidence = {
    format: 'csv', complete: true, coverage: 'full', size_bytes: 19933635, sha256: 'synthetic-hash', rows: 100000, restricted: true,
    sensitive_columns: [{ column_index: 6, categories: ['government_identifier'], nonempty_values: 100000, pattern_matches: { hkid_shape: 100000 } }],
  }
  request.decision.findings = [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'attachment_bulk_sensitive_data', severity: 'critical', action: 'observe', description: 'Restricted attachment detected', attachment: evidence }]
  const session = buildSessions([request])[0]
  assert.deepEqual(session.findings[0].attachment, evidence)
  assert.ok(!JSON.stringify(session.behavior).includes('synthetic-hash'))
})

test('Gemini attachment-only evidence joins the nearest conversation without a blank message', () => {
  const prompt = message('request-prompt', 'c_0123456789abcdef', 'outbound', '2020-01-01T01:05:00Z', 'Redacted Gemini prompt')
  prompt.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  prompt.decision.findings = []
  const evidence = { format: 'zip', complete: false, coverage: 'partial', size_bytes: 251378, sha256: 'synthetic-archive', rows: 322450, restricted: true }
  const upload = {
    event_id: 'evt-upload', endpoint_id: prompt.endpoint_id, occurred_at: '2020-01-01T01:01:00Z',
    decision: {
      id: 'request-upload', session_id: 'gateway|10.128.1.194', verdict: 'allow', transport: 'http', direction: 'outbound',
      attribution: { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 },
      findings: [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'attachment_bulk_sensitive_data', severity: 'critical', action: 'observe', data_categories: ['customer_data'], sensitivity: 'restricted', movement_context: 'external_ai_upload', attachment: evidence }],
    },
  }
  const sessions = buildSessions([upload, prompt])
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, 'c_0123456789abcdef')
  assert.equal(sessions[0].message_count, 1)
  assert.equal(sessions[0].finding_count, 1)
  assert.deepEqual(sessions[0].findings[0].attachment, evidence)
  assert.equal(sessions[0].behavior.coverage, 'observed_messages_and_attachments')
})

test('Gemini attachment correlation excludes socket telemetry even when it is nearer', () => {
  const intended = message('request-intended', 'c_0123456789abcdef', 'outbound', '2026-12-04T12:21:12.092702692Z', 'Redacted intended prompt')
  intended.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  intended.decision.findings = []
  const socket = message('request-socket', '10.128.1.194', 'outbound', '2026-12-04T12:20:31.707668864Z', 'Mislabeled socket content')
  socket.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  socket.decision.findings = []
  const evidence = { format: 'zip', complete: false, coverage: 'partial', size_bytes: 251378, sha256: 'synthetic-archive', rows: 322450, restricted: true }
  const upload = {
    event_id: 'evt-upload-ambiguous', endpoint_id: intended.endpoint_id, occurred_at: '2026-12-04T12:20:30.949828524Z',
    decision: {
      id: 'request-upload-ambiguous', session_id: intended.endpoint_id, verdict: 'allow', transport: 'http', direction: 'outbound',
      attribution: { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 },
      findings: [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'attachment_bulk_sensitive_data', severity: 'critical', action: 'observe', attachment: evidence }],
    },
  }
  const sessions = buildSessions([upload, socket, intended])
  const intendedSession = sessions.find((item) => item.id === intended.decision.session_id)
  const socketSession = sessions.find((item) => item.id === socket.decision.session_id)
  assert.equal(intendedSession.finding_count, 1)
  assert.deepEqual(intendedSession.findings[0].attachment, evidence)
  assert.equal(socketSession, undefined, 'IP-only socket telemetry must not become a Gemini session')
})

test('structured attachment evidence leads generic session observations', () => {
  const prompt = message('request-prompt-priority', 'c_fedcba9876543210', 'outbound', '2026-12-04T12:21:12.092702692Z', 'Redacted Gemini prompt')
  prompt.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  prompt.decision.findings = [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'body_entropy', severity: 'high', action: 'observe', description: 'Generic opaque-content observation' }]
  const evidence = { format: 'zip', complete: false, coverage: 'partial', size_bytes: 251378, sha256: 'synthetic-archive', rows: 322450, restricted: true }
  const upload = {
    event_id: 'evt-upload-priority', endpoint_id: prompt.endpoint_id, occurred_at: '2026-12-04T12:20:30.949828524Z',
    decision: {
      id: 'request-upload-priority', session_id: prompt.endpoint_id, verdict: 'allow', transport: 'http', direction: 'outbound',
      attribution: { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 },
      findings: [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'attachment_bulk_sensitive_data', severity: 'critical', action: 'observe', attachment: evidence }],
    },
  }
  const session = buildSessions([prompt, upload])[0]
  assert.equal(session.finding_count, 2)
  assert.equal(session.findings[0].rule_id, 'attachment_bulk_sensitive_data')
  assert.equal(session.findings[1].rule_id, 'body_entropy')
})

test('session projection normalizes duplicate categories in retained attachment evidence', () => {
  const request = message('request-legacy-attachment', 'copilot:legacy-attachment', 'outbound', '2020-01-01T01:00:00Z', 'Redacted attachment prompt')
  request.decision.findings = [{
    source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'attachment_bulk_sensitive_data', severity: 'critical', action: 'observe',
    attachment: { format: 'csv', complete: true, coverage: 'full', size_bytes: 1000, sha256: 'synthetic', rows: 150, restricted: true,
      sensitive_columns: [{ column_index: 3, categories: ['email_address', 'email_address'], nonempty_values: 150 }] },
  }]
  const session = buildSessions([request])[0]
  assert.deepEqual(session.findings[0].attachment.sensitive_columns[0].categories, ['email_address'])
})

test('Copilot attachment-only evidence joins the nearest conversation UUID', () => {
  const sessionID = 'd3140d4b-12ab-4029-8e85-cb64e8f304ee'
  const prompt = message('copilot-prompt', sessionID, 'outbound', '2026-12-05T10:46:29Z', 'Redacted Copilot prompt')
  prompt.decision.findings = []
  const evidence = { format: 'csv', complete: true, coverage: 'full', size_bytes: 19933635, sha256: 'synthetic-copilot-csv', rows: 100000, restricted: true }
  const upload = {
    event_id: 'evt-copilot-upload', endpoint_id: prompt.endpoint_id, occurred_at: '2026-12-05T10:45:57Z',
    decision: {
      id: 'request-copilot-upload', session_id: prompt.endpoint_id, verdict: 'allow', transport: 'http', direction: 'outbound',
      attribution: { provider: 'Microsoft Copilot', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 },
      findings: [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'attachment_bulk_sensitive_data', severity: 'critical', action: 'observe', data_categories: ['customer_data'], sensitivity: 'restricted', movement_context: 'external_ai_upload', attachment: evidence }],
    },
  }
  const sessions = buildSessions([upload, prompt])
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, sessionID)
  assert.equal(sessions[0].message_count, 1)
  assert.deepEqual(sessions[0].findings[0].attachment, evidence)
  assert.equal(sessions[0].behavior.coverage, 'observed_messages_and_attachments')
})

test('endpoint-scoped sessions remain isolated by provider', () => {
  const copilot = message('copilot-fallback', '10.128.1.194', 'outbound', '2026-12-05T10:45:57Z', 'Copilot content')
  const gemini = message('gemini-fallback', 'c_0123456789abcdef', 'outbound', '2026-12-05T10:45:58Z', 'Gemini content')
  gemini.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  const sessions = buildSessions([copilot, gemini])
  assert.equal(sessions.length, 2)
  assert.equal(sessions.find((item) => item.provider === 'Microsoft Copilot').message_count, 1)
  assert.equal(sessions.find((item) => item.provider === 'Gemini').message_count, 1)
})

test('Copilot telemetry, search, state, and form payloads do not become conversations', () => {
  const telemetry = message('telemetry', '10.128.1.194', 'outbound', '2026-12-05T10:45:57Z', '{"events":[{"name":"upload"}]}')
  const search = message('search', '10.128.1.194', 'outbound', '2026-12-05T10:45:58Z', '{"EntityRequests":[]}')
  const state = message('state', '10.128.1.194', 'outbound', '2026-12-05T10:45:59Z', '{"state":{"conversationId":"d3140d4b-12ab-4029-8e85-cb64e8f304ee"}}')
  const form = message('form', '10.128.1.194', 'outbound', '2026-12-05T10:46:00Z', 'fieldA=1&fieldB=2')
  const chat = message('chat', 'copilot:one', 'outbound', '2026-12-05T10:46:01Z', 'Redacted user prompt')
  const sessions = buildSessions([telemetry, search, state, form, chat])
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, 'copilot:one')
  assert.equal(sessions[0].message_count, 1)
})

function browserObservationEvent(overrides = {}) {
  return {
    event_id: 'browser-observation-1', endpoint_id: '10.128.1.194', occurred_at: '2026-12-05T10:45:58Z',
    decision: {
      id: 'browser-decision-1', session_id: 'browser:attempt-1', verdict: 'allow', transport: 'http', direction: 'outbound',
      attribution: { provider: 'Gemini', channel: 'browser_extension', evidence: 'native_messaging', confidence: 0.98 },
      findings: [],
      browser_evidence: {
        attempt_id: 'attempt-1', artifact_id: 'artifact-1', provider: 'gemini', action: 'submit', artifact_kind: 'prompt',
        extension_version: '0.1.0', content_sha256: 'synthetic-prompt', coverage: 'full', reason_code: 'ok',
        correlation_state: 'unmatched', captured_at: '2026-12-05T10:45:57Z', completed_at: '2026-12-05T10:45:58Z',
        ...overrides,
      },
    },
  }
}

test('matched browser observation joins network primary without a duplicate session', () => {
  const prompt = message('network-prompt', 'c_0123456789abcdef', 'outbound', '2026-12-05T10:46:01Z', 'Redacted Gemini prompt')
  prompt.event_id = 'network-primary'
  prompt.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  prompt.decision.findings = []
  const browser = browserObservationEvent({ correlation_state: 'matched', matched_event_id: 'network-primary' })
  const sessions = buildSessions([browser, prompt])
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, 'c_0123456789abcdef')
  assert.equal(sessions[0].browser_observations.length, 1)
  assert.equal(sessions[0].browser_observations[0].correlation_state, 'matched')
})

test('unmatched browser prompt remains separate from the nearest conversation', () => {
  const prompt = message('network-nearest', 'c_0123456789abcdef', 'outbound', '2026-12-05T10:46:01Z', 'Redacted Gemini prompt')
  prompt.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  prompt.decision.findings = []
  const browser = browserObservationEvent()
  const sessions = buildSessions([browser, prompt])
  assert.equal(sessions.length, 2)
  const observation = sessions.find((item) => item.id === 'browser:attempt-1')
  assert.ok(observation)
  assert.equal(observation.browser_observations.length, 1)
  assert.equal(observation.browser_observations[0].correlation_state, 'unmatched')
  assert.equal(observation.behavior.coverage, 'browser_observation_only')
})

test('matched browser evidence uses the network primary endpoint identity', () => {
  const prompt = message('network-prompt', 'c_0123456789abcdef', 'outbound', '2026-12-05T10:46:01Z', 'Redacted Gemini prompt')
  prompt.event_id = 'network-primary'
  prompt.endpoint_id = '10.128.1.100'
  prompt.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85 }
  prompt.decision.findings = []
  const browser = browserObservationEvent({ correlation_state: 'matched', matched_event_id: 'network-primary' })
  browser.endpoint_id = 'NGHKPC1002'
  const sessions = buildSessions([browser, prompt])
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, 'c_0123456789abcdef')
  assert.equal(sessions[0].endpoint_id, '10.128.1.100')
  assert.equal(sessions[0].browser_observations.length, 1)
})


test('Ask resubmission produces one complete conversation with one primary browser observation', () => {
  const request = message('network-request', 'c_0123456789abcdef', 'outbound', '2026-12-05T10:46:01Z', 'Redacted Gemini request')
  request.event_id = 'network-primary'
  request.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.9 }
  request.decision.findings = []
  const response = message('network-response', 'c_0123456789abcdef', 'inbound', '2026-12-05T10:46:03Z', 'Redacted Gemini response')
  response.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.9 }
  response.decision.findings = []

  const primary = browserObservationEvent({ correlation_state: 'matched', matched_event_id: 'network-primary' })
  primary.event_id = 'browser:attempt-2'
  primary.decision.session_id = 'browser:attempt-2'
  primary.decision.browser_evidence.attempt_id = 'attempt-2'
  primary.decision.findings = [{ source: 'pipelock', kind: 'secret_or_dlp', rule_id: 'Hong Kong Identity Card', severity: 'high', action: 'observe', description: 'Metadata only', data_categories: ['HKID'], match_count: 5 }]
  const superseded = structuredClone(primary)
  superseded.event_id = 'browser:attempt-1'
  superseded.decision.session_id = 'browser:attempt-1'
  superseded.decision.browser_evidence.attempt_id = 'attempt-1'
  superseded.decision.browser_evidence.correlation_state = 'superseded'
  superseded.decision.browser_evidence.matched_attempt_id = 'attempt-2'

  const sessions = buildSessions([superseded, primary, request, response])
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, 'c_0123456789abcdef')
  assert.equal(sessions[0].message_count, 2)
  assert.deepEqual(sessions[0].messages.map((item) => item.direction), ['outbound', 'inbound'])
  assert.equal(sessions[0].browser_observations.length, 1)
  assert.equal(sessions[0].browser_observations[0].attempt_id, 'attempt-2')
  assert.equal(sessions[0].browser_observations[0].correlation_state, 'matched')
  assert.equal(sessions[0].findings.find((finding) => finding.rule_id === 'Hong Kong Identity Card').match_count, 5)
})

test('superseded browser evidence never creates a standalone session', () => {
  const superseded = browserObservationEvent({ correlation_state: 'superseded', matched_event_id: 'network-primary', matched_attempt_id: 'attempt-2' })
  assert.deepEqual(buildSessions([superseded]), [])
})


test('Gemini gateway catch-all telemetry stays in audit events without a Sessions row', () => {
  const telemetry = message('gateway-catch-all', '10.128.1.100', 'outbound', '2026-12-17T04:11:00Z', 'Redacted non-conversation gateway payload')
  telemetry.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.8 }
  telemetry.decision.findings = []
  const request = message('network-request', 'c_44cd070602fda6ea', 'outbound', '2026-12-18T01:39:00Z', 'Redacted Gemini request')
  request.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.9 }
  request.decision.findings = []
  const response = message('network-response', 'c_44cd070602fda6ea', 'inbound', '2026-12-18T01:39:04Z', 'Redacted Gemini response')
  response.decision.attribution = { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.9 }
  response.decision.findings = []
  const events = [telemetry, request, response]
  const sessions = buildSessions(events)
  assert.equal(sessions.length, 1)
  assert.equal(sessions[0].id, 'c_44cd070602fda6ea')
  assert.equal(sessions[0].message_count, 2)
  assert.ok(!sessions.some((session) => session.id === '10.128.1.100'))
  assert.equal(events.length, 3, 'filtering the projection must not delete audit events')
  assert.equal(events[0].event_id, 'evt-gateway-catch-all')
})
