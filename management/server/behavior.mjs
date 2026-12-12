// Behavior evidence is a metadata-only projection of decoded, redacted AI events.
// It deliberately excludes message bodies, finding descriptions, cookies, and credentials.
const severityRank = { other: 0, low: 1, medium: 2, high: 3, critical: 4 }
const maxFlows = 24
const maxReferencesPerFlow = 100

function safeLabel(value, fallback = 'Unknown') {
  if (typeof value !== 'string') return fallback
  const normalized = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim()
  return normalized ? normalized.slice(0, 80) : fallback
}

function severity(value) {
  const normalized = typeof value === 'string' ? value.toLowerCase() : 'other'
  return Object.hasOwn(severityRank, normalized) ? normalized : 'other'
}

function higherSeverity(left, right) {
  return severityRank[right] > severityRank[left] ? right : left
}

export function intentFor(decision = {}) {
  const candidate = decision.intent || decision.task_intent
  if (!candidate || typeof candidate !== 'object') {
    return { label: 'Unknown intent', origin: 'unknown', confidence: 0, basis: 'insufficient_metadata' }
  }
  if (candidate.abstained === true) return { label: 'Unknown intent', origin: 'unknown', confidence: 0, basis: 'model_abstained' }
  const label = safeLabel(candidate.label, '')
  if (!label) return { label: 'Unknown intent', origin: 'unknown', confidence: 0, basis: 'insufficient_metadata' }
  const origin = candidate.origin === 'declared' ? 'declared' : 'inferred'
  const supplied = Number(candidate.confidence)
  const confidence = origin === 'declared' ? 1 : Number.isFinite(supplied) ? Math.max(0, Math.min(1, supplied)) : 0
  return { label, origin, confidence, basis: origin === 'declared' ? 'explicit_task_metadata' : 'model_assessment', evaluated_at: safeLabel(candidate.evaluated_at, '') || undefined }
}

export function classificationFor(finding = {}) {
  const kind = safeLabel(finding.kind, '').toLowerCase()
  const rule = safeLabel(finding.rule_id, '').toLowerCase()
  const source = safeLabel(finding.source, '').toLowerCase()
  const findingSeverity = safeLabel(finding.severity, 'other').toLowerCase()
  const text = `${kind} ${rule}`
  // Security detections are not evidence that sensitive data was present.
  if (['prompt_injection', 'tool_poison', 'credential_harvest', 'unsafe_prompt', 'url', 'guardrail', 'redaction', 'analyzer_unavailable', 'phishing', 'possible_data_leakage', 'sensitive_data'].includes(kind)) return null
  // Balanced low-severity findings are contextual metadata, not data movement.
  if (source === 'presidio' && findingSeverity === 'low') return null
  // Strict mode can restore legacy high-severity classification explicitly.
  if (['date_time', 'location'].includes(rule)) return findingSeverity === 'high' ? 'Other classified data' : null
  if (/secret|credential|password|token|api[ _-]?key|aws[ _-]?access|private[ _-]?key/.test(text)) return 'Credentials & secrets'
  if (/hkid|government|passport|national|ssn|tax|driver|identity|id[ _-]?card/.test(text)) return 'Government IDs'
  if (/credit|payment|card|iban|bank|financial/.test(text)) return 'Financial & payment data'
  if (/health|medical|diagnos|\bphi\b/.test(text)) return 'Health data'
  if (/email|phone|address|contact|location/.test(text)) return 'Contact details'
  if (/source[ _-]?code|intellectual|proprietary/.test(text)) return 'Source code & IP'
  if (/person|birth|\bdob\b/.test(text)) return 'Personal data'
  if (/\bpii\b|dlp/.test(text) || source === 'presidio') return 'Other classified data'
  return null
}

const semanticCategoryLabels = {
  pii: 'Personal data', phi: 'Health data', customer_data: 'Customer data', employee_data: 'Employee data',
  financial_data: 'Financial & payment data', contract: 'Contracts & legal data', credentials: 'Credentials & secrets',
  source_code: 'Source code & IP', corporate_confidential: 'Company confidential data', other_sensitive: 'Other classified data',
}

export function classificationsFor(finding = {}) {
  if (Array.isArray(finding.data_categories) && finding.data_categories.length) {
    return [...new Set(finding.data_categories.map((category) => semanticCategoryLabels[safeLabel(category, '')]).filter(Boolean))]
  }
  const legacy = classificationFor(finding)
  return legacy ? [legacy] : []
}

function isMCP(decision) {
  return decision.transport === 'mcp' || String(decision.attribution?.channel || '').toLowerCase().includes('mcp')
}

export function destinationFor(event) {
  const decision = event.decision || {}
  const provider = safeLabel(decision.attribution?.service_name || decision.attribution?.provider, 'Unknown provider')
  if (decision.direction === 'inbound') return isMCP(decision) ? 'Agent / model context' : 'Endpoint browser'
  return provider
}

export function sourceFor(event) {
  const decision = event.decision || {}
  const provider = safeLabel(decision.attribution?.service_name || decision.attribution?.provider, 'Unknown provider')
  if (decision.direction === 'inbound') return isMCP(decision) ? 'MCP tool response' : provider
  return isMCP(decision) ? 'Agent / tool request' : `Endpoint ${safeLabel(event.endpoint_id)} · user prompt`
}

function decodedEvent(event) {
  return typeof event?.redacted_text === 'string' && event.redacted_text.trim()
    && event.decision?.session_id && event.decision?.attribution?.provider
}

function matchesFilters(event, intent, classification, destination, filters) {
  const decision = event.decision
  if (filters.provider && decision.attribution.provider !== filters.provider) return false
  if (filters.endpoint_id && event.endpoint_id !== filters.endpoint_id) return false
  if (filters.intent && intent.label !== filters.intent) return false
  if (filters.classification && classification !== filters.classification) return false
  if (filters.destination && destination !== filters.destination) return false
  if (filters.severity && filters.severity !== 'all') {
    const matches = (decision.findings || []).some((finding) => severity(finding.severity) === filters.severity)
    if (!matches) return false
  }
  return true
}

import { endpointUserFor } from './identity.mjs'

export function buildBehavior(events, filters = {}, endpointUsers = new Map()) {
  const flows = new Map()
  const sessions = new Map()
  const options = { providers: new Set(), endpoints: new Set(), intents: new Set(), classifications: new Set(), destinations: new Set() }

  for (const event of events) {
    if (!decodedEvent(event)) continue
    const decision = event.decision
    const intent = intentFor(decision)
    const destination = destinationFor(event)
    const provider = safeLabel(decision.attribution.provider)
    const endpointID = safeLabel(event.endpoint_id)
    const sessionID = safeLabel(decision.session_id)
    const sessionKey = `${endpointID}\0${sessionID}`
    const findings = Array.isArray(decision.findings) ? decision.findings : []
    const classifications = [...new Set(findings.flatMap(classificationsFor))]
    if (!classifications.length) classifications.push('No sensitive data')

    options.providers.add(provider)
    options.endpoints.add(endpointID)
    options.intents.add(intent.label)
    options.destinations.add(destination)
    for (const classification of classifications) options.classifications.add(classification)

    const session = sessions.get(sessionKey) || {
      id: sessionID, endpoint_id: endpointID, provider, last_seen: event.occurred_at,
      sensitive: false, unknown_intent: true, shadow_ai: false, flagged: false,
    }
    session.last_seen = session.last_seen > event.occurred_at ? session.last_seen : event.occurred_at
    session.unknown_intent &&= intent.origin === 'unknown'
    session.shadow_ai ||= Boolean(decision.attribution.shadow_ai)
    for (const finding of findings) {
      const level = severity(finding.severity)
      if (level === 'high' || level === 'critical') session.flagged = true
    }

    const endpointUser = endpointUserFor(event, endpointUsers)
    for (const classification of classifications) {
      if (!matchesFilters(event, intent, classification, destination, filters)) continue
      if (classification !== 'No sensitive data') session.sensitive = true
      const key = JSON.stringify([intent.label, classification, destination])
      const flow = flows.get(key) || {
        id: key, intent: intent.label, intent_origin: intent.origin, intent_confidence: intent.confidence,
        classification, destination, severity: 'other', event_count: 0, last_seen: event.occurred_at,
        providers: new Set(), endpoints: new Set(), users: new Set(), references: new Map(),
      }
      flow.event_count += 1
      flow.last_seen = flow.last_seen > event.occurred_at ? flow.last_seen : event.occurred_at
      flow.providers.add(provider)
      flow.endpoints.add(endpointID)
      flow.users.add(endpointUser)
      for (const finding of findings) flow.severity = higherSeverity(flow.severity, severity(finding.severity))
      const reference = flow.references.get(sessionKey) || {
        id: sessionID, endpoint_id: endpointID, endpoint_user: endpointUser, provider, last_seen: event.occurred_at,
        intent_origin: intent.origin, intent_confidence: intent.confidence,
      }
      reference.last_seen = reference.last_seen > event.occurred_at ? reference.last_seen : event.occurred_at
      flow.references.set(sessionKey, reference)
      flows.set(key, flow)
    }
    sessions.set(sessionKey, session)
  }

  const retainedSessions = new Set()
  for (const flow of flows.values()) for (const key of flow.references.keys()) retainedSessions.add(key)
  const filteredSessions = [...sessions.values()].filter((session) => retainedSessions.has(`${session.endpoint_id}\0${session.id}`))
  const sortedFlows = [...flows.values()].sort((left, right) => severityRank[right.severity] - severityRank[left.severity]
    || right.references.size - left.references.size || right.last_seen.localeCompare(left.last_seen))

  return {
    summary: {
      sessions: filteredSessions.length,
      sensitive_sessions: filteredSessions.filter((session) => session.sensitive).length,
      unknown_intent_sessions: filteredSessions.filter((session) => session.unknown_intent).length,
      shadow_ai_sessions: filteredSessions.filter((session) => session.shadow_ai).length,
      flagged_sessions: filteredSessions.filter((session) => session.flagged).length,
    },
    flows: sortedFlows.slice(0, maxFlows).map((flow) => ({
      id: flow.id, intent: flow.intent, intent_origin: flow.intent_origin, intent_confidence: flow.intent_confidence,
      classification: flow.classification, destination: flow.destination, severity: flow.severity,
      session_count: flow.references.size, event_count: flow.event_count, last_seen: flow.last_seen,
      providers: [...flow.providers].sort(), endpoints: [...flow.endpoints].sort(), users: [...flow.users].sort(),
      session_refs: [...flow.references.values()].sort((a, b) => b.last_seen.localeCompare(a.last_seen)).slice(0, maxReferencesPerFlow),
      session_refs_truncated: flow.references.size > maxReferencesPerFlow,
    })),
    total_flows: sortedFlows.length,
    flows_limited: sortedFlows.length > maxFlows,
    options: Object.fromEntries(Object.entries(options).map(([key, values]) => [key, [...values].sort()])),
    privacy: { content: 'excluded', evidence: 'redacted_session_metadata', intent: 'observed_metadata_or_unknown' },
    counting: 'Distinct sessions per complete path. Sessions with multiple classifications or destinations appear in more than one path.',
  }
}
