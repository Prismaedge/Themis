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

import { endpointUserFor } from './identity.mjs'

const attachmentCorrelationWindowMs = 15 * 60_000

function hasAttachmentEvidence(decision) {
  return (decision.findings || []).some((finding) => finding.attachment)
}

function isCopilotNonConversationPayload(content) {
  if (!content) return false
  const trimmed = content.trim()
  if (!/\s/.test(trimmed) && trimmed.includes('=') && trimmed.includes('&')) return true
  if (!trimmed.startsWith('{')) return false
  try {
    const value = JSON.parse(trimmed)
    if (!value || typeof value !== 'object' || Array.isArray(value)) return false
    return Array.isArray(value.events) || 'EntityRequests' in value || 'state' in value || 'context' in value
  } catch {
    return false
  }
}

function normalizedAttachment(evidence) {
  if (!evidence) return undefined
  if (!Array.isArray(evidence.sensitive_columns)) return { ...evidence }
  return {
    ...evidence,
    sensitive_columns: evidence.sensitive_columns.map((column) => ({
      ...column, categories: [...new Set(column.categories || [])].sort(),
    })),
  }
}

function nearestConversation(candidates, occurredAt) {
  const timestamp = Date.parse(occurredAt)
  if (!Number.isFinite(timestamp) || !candidates?.length) return ''
  let low = 0
  let high = candidates.length
  while (low < high) {
    const middle = Math.floor((low + high) / 2)
    if (candidates[middle].timestamp < timestamp) low = middle + 1
    else high = middle
  }
  const nearby = []
  if (low < candidates.length) nearby.push(candidates[low])
  if (low > 0) nearby.push(candidates[low - 1])
  let nearest = null
  for (const candidate of nearby) {
    const distance = Math.abs(candidate.timestamp - timestamp)
    if (distance > attachmentCorrelationWindowMs) continue
    if (!nearest || distance < nearest.distance || (distance === nearest.distance && candidate.timestamp > nearest.timestamp)) {
      nearest = { ...candidate, distance }
    }
  }
  return nearest?.session_id || ''
}

function correlatableConversation(provider, sessionID) {
  if (provider === 'Gemini') return /^c_[a-f0-9]{16}$/.test(sessionID)
  if (provider === 'Microsoft Copilot') return /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(sessionID)
  return false
}

export function buildSessions(events, endpointUsers = new Map()) {
  const conversations = new Map()
  for (const event of events) {
    const decision = event.decision || {}
    const content = typeof event.redacted_text === 'string' ? event.redacted_text.trim() : ''
    const provider = decision.attribution?.provider
    if (provider === 'Microsoft Copilot' && isCopilotNonConversationPayload(content)) continue
    if (!content || !correlatableConversation(provider, decision.session_id)) continue
    const key = `${event.endpoint_id}\0${provider}`
    const candidates = conversations.get(key) || []
    candidates.push({ session_id: decision.session_id, timestamp: Date.parse(event.occurred_at) })
    conversations.set(key, candidates)
  }
  for (const candidates of conversations.values()) candidates.sort((a, b) => a.timestamp - b.timestamp)

  const networkPrimaries = new Map()
  for (const event of events) {
    if (!event.decision?.browser_evidence && event.decision?.session_id) networkPrimaries.set(event.event_id, { sessionID: event.decision.session_id, endpointID: event.endpoint_id })
  }

  const groups = new Map()
  for (const event of events) {
    if (event.decision?.browser_evidence?.correlation_state === 'superseded') continue
    let decision = event.decision || {}
    const browser = decision.browser_evidence
    const primary = browser?.correlation_state === 'matched' ? networkPrimaries.get(browser.matched_event_id) : null
    const endpointID = primary?.endpointID || event.endpoint_id
    if (browser) {
      decision = { ...decision, session_id: primary?.sessionID || `browser:${browser.attempt_id}` }
    }
    const content = typeof event.redacted_text === 'string' ? event.redacted_text.trim() : ''
    const attachmentEvidence = hasAttachmentEvidence(decision)
    const provider = decision.attribution?.provider
    if (provider === 'Microsoft Copilot' && isCopilotNonConversationPayload(content)) continue
    if (!browser && !content && attachmentEvidence && (provider === 'Gemini' || provider === 'Microsoft Copilot')) {
      const key = `${event.endpoint_id}\0${provider}`
      const sessionID = nearestConversation(conversations.get(key), event.occurred_at)
      if (sessionID) decision = { ...decision, session_id: sessionID }
    }
    // Gemini gateway catch-all buckets (for example an endpoint IP) are audit
    // telemetry, not conversation identities. Keep their events but do not turn
    // them into Sessions entries or let them capture a browser observation.
    if (!browser && provider === 'Gemini' && !correlatableConversation(provider, decision.session_id)) continue
    if (browser && primary && provider === 'Gemini' && !correlatableConversation(provider, primary.sessionID)) continue
    if ((!content && !attachmentEvidence && !browser) || !decision.session_id || !decision.attribution?.provider) continue
    const key = `${endpointID}\0${decision.attribution.provider}\0${decision.session_id}`
    const session = groups.get(key) || {
      id: decision.session_id, provider: decision.attribution.provider,
      service_name: decision.attribution.service_name || decision.attribution.provider,
      endpoint_id: endpointID, endpoint_user: endpointUserFor({ ...event, endpoint_id: endpointID }, endpointUsers), started_at: event.occurred_at,
      last_seen: event.occurred_at, messages: [], findings: [], analysisWarnings: [], verdicts: [],
      transports: new Set(), channels: new Set(), evidence: new Set(), confidence: 0,
      intent: intentFor(), sources: new Set(), destinations: new Set(), classifications: new Map(), policyVersions: new Set(),
      messageIndex: new Map(), findingIDs: new Set(), browserAttemptIDs: new Set(), browser_observations: [], hasAttachments: false, status: 'active',
    }
    if (browser && !session.browserAttemptIDs.has(browser.attempt_id)) {
      session.browserAttemptIDs.add(browser.attempt_id)
      session.browser_observations.push({
        attempt_id: browser.attempt_id, artifact_id: browser.artifact_id, provider: browser.provider,
        action: browser.action, artifact_kind: browser.artifact_kind, extension_version: browser.extension_version,
        media_type: browser.media_type, size_bytes: browser.size_bytes, coverage: browser.coverage,
        reason_code: browser.reason_code, correlation_state: browser.correlation_state,
        matched_event_id: browser.matched_event_id, matched_attempt_id: browser.matched_attempt_id,
        captured_at: browser.captured_at, completed_at: browser.completed_at,
      })
    }
    if (content) {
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
    }
    session.hasAttachments ||= attachmentEvidence || browser?.artifact_kind === 'attachment'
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
        const retained = { id, source: finding.source, kind: finding.kind, rule_id: finding.rule_id, severity: finding.severity, action: finding.action, description: finding.description, confidence: finding.confidence, data_categories: finding.data_categories, match_count: finding.match_count, sensitivity: finding.sensitivity, movement_context: finding.movement_context, confidence_basis: finding.confidence_basis, policy_version: finding.policy_version, attack_mappings: finding.attack_mappings, attachment: normalizedAttachment(finding.attachment) }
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
    const { intent, sources, destinations, classifications, policyVersions, messageIndex, findingIDs, hasAttachments, ...retained } = session
    return {
      ...retained,
      findings: [...session.findings].sort((a, b) => Number(Boolean(b.attachment)) - Number(Boolean(a.attachment))),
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
        policy_versions: [...policyVersions], content: 'redacted',
        coverage: session.messageIndex.size === 0 ? (hasAttachments ? 'attachment_only' : 'browser_observation_only') : hasAttachments ? 'observed_messages_and_attachments' : 'observed_messages_only',
      },
    }
  }).sort((a, b) => b.last_seen.localeCompare(a.last_seen))
}
