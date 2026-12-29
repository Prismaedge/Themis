import test from 'node:test'
import assert from 'node:assert/strict'
import { eventDetailModel } from './eventAvailability.ts'
import type { Endpoint, ThemisEvent } from './types'

function baseEvent(): ThemisEvent {
  return {
    event_id: 'evt-metadata-only', endpoint_id: '10.128.1.100', endpoint_user: 'NGHKPC1002\\tsupport', occurred_at: '2026-12-26T12:20:02Z',
    decision: {
      id: 'flow-1', session_id: '10.128.1.100', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: '2026-12-26T12:20:02Z',
      host: 'signaler-pa.clients6.google.com',
      attribution: { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.85, shadow_ai: false },
      findings: [], coverage: { mediated: true, content_inspected: false },
    },
  }
}

function endpoint(): Endpoint {
  return {
    id: '10.128.1.100', hostname: 'NGHKPC1002', user: 'NGHKPC1002\\tsupport', os: 'Windows', version: '0.1.28',
    status: 'online', coverage: 'managed', last_seen: '2026-12-26T12:19:00Z', last_heartbeat: '2026-12-26T12:19:00Z', policy: 'current',
  }
}

function field(model: ReturnType<typeof eventDetailModel>, id: string) {
  const value = model.fields.find((item) => item.id === id)
  assert.ok(value, `missing field ${id}`)
  return value
}

test('metadata-only Allow screenshot uses coverage and provenance rather than generic missing labels', () => {
  const model = eventDetailModel(baseEvent(), endpoint())
  assert.equal(field(model, 'detector').value, 'Not inspected')
  assert.equal(field(model, 'detector').state, 'not_inspected')
  assert.equal(field(model, 'data-types').value, 'Not inspected')
  assert.equal(field(model, 'data-types').state, 'not_inspected')
  assert.equal(field(model, 'browser').state, 'not_applicable')
  assert.equal(field(model, 'browser').value, 'Not applicable')
  assert.equal(field(model, 'ip-address').value, 'Not recorded in event schema v1')
  assert.equal(field(model, 'ip-address').state, 'legacy_unavailable')
  assert.equal(field(model, 'attribution-confidence').label, 'Provider attribution confidence')
  assert.equal(field(model, 'attribution-confidence').value, '85%')
  assert.equal(field(model, 'semantic-analysis').value, 'Not requested')
  assert.match(model.coverage, /Policy outcome: allow/)
  assert.match(model.coverage, /Content inspected: false/)
  assert.equal(model.emptyFindings, 'No content inspection performed; no metadata findings.')
})

test('completed inspection with no findings is an observed negative result', () => {
  const event = baseEvent()
  event.decision.coverage.content_inspected = true
  const model = eventDetailModel(event)
  assert.equal(field(model, 'detector').state, 'observed_none')
  assert.equal(field(model, 'detector').value, 'No security findings detected')
  assert.equal(field(model, 'data-types').state, 'observed_none')
  assert.equal(field(model, 'data-types').value, 'No sensitive data detected')
  assert.equal(model.emptyFindings, 'No security findings detected in the inspected content.')
})

test('detector identities and data categories are displayed without interpretation', () => {
  const event = baseEvent()
  event.decision.coverage.content_inspected = true
  event.decision.findings.push({ source: 'pipelock', kind: 'dlp', rule_id: 'HKID_RULE', severity: 'high', action: 'block', description: 'Synthetic finding', data_categories: ['pii'] })
  const model = eventDetailModel(event)
  assert.equal(field(model, 'detector').value, 'HKID_RULE')
  assert.equal(field(model, 'detector').state, 'present')
  assert.equal(field(model, 'data-types').value, 'pii')
  assert.equal(field(model, 'data-types').state, 'present')
})

test('current Access Control names label stable logical and scoped event rule IDs without rewriting evidence', () => {
  for (const ruleID of ['temporary-outlook-navigation-audit', 'scope-outlook-access']) {
    const event = baseEvent()
    event.decision.findings.push({ source: 'themis', kind: 'web_access', rule_id: ruleID, severity: 'medium', action: 'observe', description: 'Synthetic navigation audit' })
    const before = JSON.stringify(event)
    const model = eventDetailModel(event, undefined, [{
      id: 'temporary-outlook-navigation-audit', name: 'Outlook access audit',
      signed_policy_ids: ['temporary-outlook-navigation-audit', 'scope-outlook-access'],
    }])
    const detector = field(model, 'detector')
    assert.equal(detector.value, 'Outlook access audit')
    assert.equal(detector.secondary, `Rule ID: ${ruleID}`)
    assert.equal(detector.source, 'current policy name')
    assert.equal(JSON.stringify(event), before)
  }
})

test('inspected findings without categories are not reported as no sensitive data', () => {
  const event = baseEvent()
  event.decision.coverage.content_inspected = true
  event.decision.findings.push({ source: 'pipelock', kind: 'unsafe_prompt', severity: 'medium', action: 'observe', description: 'Synthetic finding' })
  const model = eventDetailModel(event)
  assert.equal(field(model, 'detector').value, 'unsafe_prompt')
  assert.equal(field(model, 'data-types').state, 'legacy_unavailable')
  assert.match(field(model, 'data-types').value, /No data categories recorded/)
})

test('browser evidence supplies extension version but not an invented browser family', () => {
  const event = baseEvent()
  event.decision.browser_evidence = {
    attempt_id: 'attempt-1', artifact_id: 'artifact-1', provider: 'Gemini', action: 'paste', artifact_kind: 'prompt', extension_version: '0.2.1',
    size_bytes: 100, coverage: 'full', reason_code: 'completed', correlation_state: 'matched', captured_at: '2026-12-26T12:20:00Z', completed_at: '2026-12-26T12:20:01Z',
  }
  const model = eventDetailModel(event)
  assert.equal(field(model, 'browser').state, 'legacy_unavailable')
  assert.match(field(model, 'browser').value, /name not recorded/)
  assert.equal(field(model, 'client-version').value, 'Browser extension 0.2.1')
  assert.equal(field(model, 'client-version').state, 'present')
})

test('sensor browser family and version are displayed with extension provenance', () => {
  const event = baseEvent()
  event.decision.sensor = { name: 'themis-browser-sensor', version: '0.2.3', record_type: 'browser_navigation', browser_family: 'Chrome', browser_version: '143.0.0.0' }
  const model = eventDetailModel(event)
  assert.equal(field(model, 'browser').value, 'Chrome 143.0.0.0')
  assert.equal(field(model, 'browser').state, 'present')
  assert.equal(field(model, 'browser').source, 'browser sensor')
  assert.equal(field(model, 'client-version').value, 'themis-browser-sensor 0.2.3')
})

test('sensor version takes precedence over endpoint inventory fallback', () => {
  const event = baseEvent()
  event.decision.sensor = { name: 'browser_sensor', version: '0.2.1', record_type: 'observation' }
  const model = eventDetailModel(event, endpoint())
  assert.equal(field(model, 'client-version').value, 'browser_sensor 0.2.1')
  assert.equal(field(model, 'client-version').state, 'present')
})

test('endpoint OS and agent versions are identified as last-known inventory evidence', () => {
  const model = eventDetailModel(baseEvent(), endpoint())
  assert.equal(field(model, 'os-version').value, 'Windows')
  assert.equal(field(model, 'os-version').source, 'endpoint inventory')
  assert.equal(field(model, 'client-version').value, 'Agent 0.1.28')
  assert.equal(field(model, 'client-version').state, 'stale')
  assert.equal(field(model, 'client-version').observedAt, '2026-12-26T12:19:00Z')
})

test('endpoint ID is never reused as source or destination IP', () => {
  const model = eventDetailModel(baseEvent(), endpoint())
  assert.equal(field(model, 'ip-address').value, 'Not recorded in event schema v1')
  assert.doesNotMatch(field(model, 'ip-address').value, /10\.128\.1\.100/)
})

test('current endpoint inventory supplies IP addresses with explicit provenance', () => {
  const inventory = { ...endpoint(), ip_addresses: ['10.128.1.100'], last_seen: '2026-12-26T12:21:00Z', last_heartbeat: '2026-12-26T12:21:00Z' }
  const address = field(eventDetailModel(baseEvent(), inventory), 'ip-address')
  assert.equal(address.value, '10.128.1.100')
  assert.equal(address.state, 'present')
  assert.equal(address.source, 'endpoint inventory')
  assert.equal(address.observedAt, '2026-12-26T12:21:00Z')
})

test('older endpoint inventory IP addresses remain visible but are marked stale', () => {
  const inventory = { ...endpoint(), ip_addresses: ['10.128.1.100'] }
  const address = field(eventDetailModel(baseEvent(), inventory), 'ip-address')
  assert.equal(address.value, '10.128.1.100')
  assert.equal(address.state, 'stale')
  assert.equal(address.source, 'endpoint inventory')
  assert.equal(address.observedAt, '2026-12-26T12:19:00Z')
})

test('event detail displays classified and unknown destination URL labels explicitly', () => {
  const classified = baseEvent()
  classified.decision.destination_categories = ['adult_content']
  const classifiedLabel = field(eventDetailModel(classified), 'url-label')
  assert.equal(classifiedLabel.value, 'adult_content')
  assert.equal(classifiedLabel.state, 'present')

  const unknown = baseEvent()
  unknown.decision.destination_categories = ['unknown']
  const unknownLabel = field(eventDetailModel(unknown), 'url-label')
  assert.equal(unknownLabel.value, 'Unknown — classification evidence insufficient')
  assert.equal(unknownLabel.state, 'unavailable')
  assert.equal(unknownLabel.reason, 'url_category_unknown')

  const absent = field(eventDetailModel(baseEvent()), 'url-label')
  assert.equal(absent.value, 'Not collected for mediated web/API flow')
  assert.equal(absent.state, 'not_collected')
})

test('asynchronous enrichment supplies drawer categories and pending text', () => {
  const event = baseEvent()
  event.url_label = { schema_version: 'themis.url_label_enrichment.v1', status: 'classified', categories: ['business'], provider: 'test-provider', provider_version: 'v1', source: 'management_async_enrichment', requested_at: '2026-12-29T00:00:00Z', completed_at: '2026-12-29T00:00:02Z', attempts: 1, error_class: '' }
  const enriched = field(eventDetailModel(event), 'url-label')
  assert.equal(enriched.value, 'business')
  assert.equal(enriched.state, 'present')
  assert.match(enriched.source || '', /test-provider/)
  event.url_label = { ...event.url_label, status: 'pending', categories: [], completed_at: '' }
  const pending = field(eventDetailModel(event), 'url-label')
  assert.equal(pending.value, 'URL label lookup pending')
  assert.equal(pending.state, 'pending')
})

test('semantic intent distinguishes present, abstained, and not requested states', () => {
  const inferred = baseEvent()
  inferred.decision.intent = { label: 'Summarize or analyze', origin: 'inferred', confidence: 0.9, model_version: 'qwen-test', evaluated_at: '2026-12-26T12:20:03Z' }
  const inferredModel = eventDetailModel(inferred)
  assert.equal(field(inferredModel, 'semantic-analysis').state, 'present')
  assert.match(field(inferredModel, 'semantic-analysis').value, /Summarize or analyze/)

  const abstained = baseEvent()
  abstained.decision.intent = { label: 'Other or unclear', origin: 'inferred', confidence: 0.25, abstained: true }
  assert.equal(field(eventDetailModel(abstained), 'semantic-analysis').state, 'abstained')
  assert.equal(field(eventDetailModel(abstained), 'semantic-analysis').value, 'Unknown intent — model abstained')

  assert.equal(field(eventDetailModel(baseEvent()), 'semantic-analysis').value, 'Not requested')
})

test('detail projection never includes evidence-only redacted content', () => {
  const event = baseEvent()
  event.redacted_text = 'synthetic-content-that-must-not-enter-the-detail-projection'
  const encoded = JSON.stringify(eventDetailModel(event, endpoint()))
  assert.doesNotMatch(encoded, /synthetic-content-that-must-not-enter-the-detail-projection/)
})

function withV2(groups: Record<string, unknown>): ThemisEvent {
  return Object.assign(baseEvent(), {
    schema_version: 'themis.security_event.v2',
    producer: { type: 'agent', id: 'NGHKPC1002', version: '0.1.28', contract_version: 'security-event-v2' },
    content_context: { status: 'not_requested' },
    analysis: { requested: false, status: 'not_requested' },
    field_meta_version: 1,
    field_meta: { 'ip-address': { state: 'legacy_unavailable', reason: 'security_event_v1' } },
  }, groups)
}

test('v2 event-time agent version overrides endpoint inventory with producer provenance', () => {
  const event = withV2({ endpoint_context: { agent_version: '0.1.29', os: { name: 'Windows', version: '11' } } })
  const model = eventDetailModel(event, endpoint())
  assert.equal(field(model, 'client-version').value, 'Agent 0.1.29')
  assert.equal(field(model, 'client-version').state, 'present')
  assert.equal(field(model, 'client-version').source, 'event producer')
  assert.equal(field(model, 'client-version').observedAt, event.occurred_at)
  assert.equal(field(model, 'os-version').value, 'Windows 11')
})

test('v2 browser context supplies browser family and extension version', () => {
  const event = withV2({ browser_context: { family: 'Chrome', version: '131.0.0.0', extension_version: '0.2.2' } })
  const model = eventDetailModel(event)
  assert.equal(field(model, 'browser').value, 'Chrome 131.0.0.0')
  assert.equal(field(model, 'browser').state, 'present')
  assert.equal(field(model, 'client-version').value, 'Browser extension 0.2.2')
})

test('v2 analysis pending is not confused with not requested or abstention', () => {
  const event = withV2({ analysis: { requested: true, status: 'pending', analysis_ids: ['analysis-1'] } })
  const semantic = field(eventDetailModel(event), 'semantic-analysis')
  assert.equal(semantic.value, 'Analysis pending')
  assert.equal(semantic.state, 'pending')
})

test('v2 analysis failure, timeout, abstention, and completion remain distinct', () => {
  for (const testCase of [
    { status: 'timeout', value: 'Analysis timed out', state: 'unavailable' },
    { status: 'failed', value: 'Analysis unavailable', state: 'unavailable' },
    { status: 'abstained', value: 'Unknown intent — model abstained', state: 'abstained' },
    { status: 'completed', value: 'Analysis completed without recorded intent', state: 'legacy_unavailable' },
  ] as const) {
    const event = withV2({ analysis: { requested: true, status: testCase.status } })
    const semantic = field(eventDetailModel(event), 'semantic-analysis')
    assert.equal(semantic.value, testCase.value)
    assert.equal(semantic.state, testCase.state)
  }
})

test('explicit v2 field metadata overrides generic fallback without inventing a value', () => {
  const event = withV2({ field_meta: { 'data-types': { state: 'redacted', reason: 'privacy_redacted', source: 'endpoint_agent' } } })
  const dataTypes = field(eventDetailModel(event), 'data-types')
  assert.equal(dataTypes.value, 'Redacted for privacy')
  assert.equal(dataTypes.state, 'redacted')
  assert.equal(dataTypes.reason, 'privacy_redacted')
  assert.equal(dataTypes.source, 'endpoint_agent')
})
