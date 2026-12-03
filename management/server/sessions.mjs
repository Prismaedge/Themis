// Sessions are reconstructed only from decoded, redacted AI messages. Raw
// CONNECT/HTTP telemetry never appears as a conversation turn.
import { classificationsFor, destinationFor, intentFor, sourceFor } from './behavior.mjs'

const severityWeight = { other: 0, low: 1, medium: 2, high: 3, critical: 4 }

function preferredIntent(current, candidate) {
  if (current.origin === 'declared') return current
  if (candidate.origin === 'declared') return candidate
  if (current.origin === 'unknown') return candidate
  return candidate.origin === 'inferred' && candidate.confidence > current.confidence ? candidate : current
}

export function buildSessions(events) {
  const groups = new Map()
  for (const event of events) {
    const decision = event.decision || {}
    const content = typeof event.redacted_text === 'string' ? event.redacted_text.trim() : ''
    if (!content || !decision.session_id || !decision.attribution?.provider) continue
    const key = `${event.endpoint_id}\0${decision.session_id}`
    const session = groups.get(key) || {
      id: decision.session_id, provider: decision.attribution.provider,
      service_name: decision.attribution.service_name || decision.attribution.provider,
      endpoint_id: event.endpoint_id, started_at: event.occurred_at,
      last_seen: event.occurred_at, messages: [], findings: [], analysisWarnings: [], verdicts: [],
      transports: new Set(), channels: new Set(), evidence: new Set(), confidence: 0,
      intent: intentFor(), sources: new Set(), destinations: new Set(), classifications: new Map(), policyVersions: new Set(),
      messageIndex: new Map(), findingIDs: new Set(), status: 'active',
    }
    const messageKey = `${decision.id}\0${decision.direction}`
    const message = session.messageIndex.get(messageKey)
    const normalized = {
      id: event.event_id, source_id: decision.id, direction: decision.direction,
      occurred_at: event.occurred_at, verdict: decision.verdict,
      transport: decision.transport, content,
    }
    if (!message) {
      session.messageIndex.set(messageKey, normalized)
      session.messages.push(normalized)
    } else if (event.occurred_at >= message.occurred_at) Object.assign(message, normalized)
    if (event.occurred_at < session.started_at) session.started_at = event.occurred_at
    if (event.occurred_at > session.last_seen) session.last_seen = event.occurred_at
    session.transports.add(decision.transport)
    session.channels.add(decision.attribution.channel)
    session.evidence.add(decision.attribution.evidence)
    session.confidence = Math.max(session.confidence, decision.attribution.confidence || 0)
    session.verdicts.push(decision.verdict)
    session.intent = preferredIntent(session.intent, intentFor(decision))
    session.sources.add(sourceFor(event))
    session.destinations.add(destinationFor(event))
    if (event.policy_hash) session.policyVersions.add(event.policy_hash)
    for (const finding of decision.findings || []) {
      const id = `${finding.source}:${finding.kind}:${finding.rule_id || ''}`
      if (!session.findingIDs.has(id)) {
        session.findingIDs.add(id)
        const retained = { id, source: finding.source, kind: finding.kind, rule_id: finding.rule_id, severity: finding.severity, action: finding.action, description: finding.description, confidence: finding.confidence, data_categories: finding.data_categories, sensitivity: finding.sensitivity, movement_context: finding.movement_context, confidence_basis: finding.confidence_basis, policy_version: finding.policy_version, attack_mappings: finding.attack_mappings }
        if (finding.kind === 'analyzer_unavailable') session.analysisWarnings.push(retained)
        else session.findings.push(retained)
      }
    }
    const classifications = [...new Set((decision.findings || []).flatMap(classificationsFor))]
    if (!classifications.length) classifications.push('No sensitive data')
    for (const label of classifications) {
      const classification = session.classifications.get(label) || { id: label, label, event_count: 0, severity: 'other', detectors: new Set() }
      classification.event_count += 1
      for (const finding of decision.findings || []) {
        const findingSeverity = severityWeight[finding.severity] === undefined ? 'other' : finding.severity
        if (severityWeight[findingSeverity] > severityWeight[classification.severity]) classification.severity = findingSeverity
        if (classificationsFor(finding).includes(label)) classification.detectors.add(finding.source || 'unknown')
      }
      session.classifications.set(label, classification)
    }
    groups.set(key, session)
  }
  const activeCutoff = Date.now() - 15 * 60_000
  return [...groups.values()].map((session) => {
    const { intent, sources, destinations, classifications, policyVersions, messageIndex, findingIDs, ...retained } = session
    return {
      ...retained,
      transports: [...session.transports], channels: [...session.channels], evidence: [...session.evidence],
      messages: session.messages.sort((a, b) => a.occurred_at.localeCompare(b.occurred_at)),
      message_count: session.messages.length,
      duration_seconds: Math.max(0, Math.round((Date.parse(session.last_seen) - Date.parse(session.started_at)) / 1000)),
      status: Date.parse(session.last_seen) >= activeCutoff ? 'active' : 'closed',
      finding_count: session.findings.length,
      analysis_warnings: session.analysisWarnings,
      behavior: {
        intent, sources: [...sources], destinations: [...destinations],
        classifications: [...classifications.values()].map((classification) => ({ ...classification, detectors: [...classification.detectors] })),
        policy_versions: [...policyVersions], content: 'redacted', coverage: 'observed_messages_only',
      },
    }
  }).sort((a, b) => b.last_seen.localeCompare(a.last_seen))
}
