import { endpointIdentityMap } from './identity.mjs'

const correlationWindowMs = 15 * 60_000

function browserEvidence(event) {
  return event?.decision?.browser_evidence || null
}

function contentIdentity(event) {
  const browser = browserEvidence(event)
  if (browser) {
    return {
      kind: browser.artifact_kind,
      hash: browser.content_sha256,
      provider: event.decision?.attribution?.provider || browser.provider,
      attemptID: browser.attempt_id,
    }
  }
  const attachments = (event?.decision?.findings || []).filter((finding) => finding.attachment?.sha256)
  if (attachments.length) {
    return { kind: 'attachment', hash: attachments[0].attachment.sha256, provider: event.decision?.attribution?.provider, attemptID: '' }
  }
  if (event?.decision?.content_fingerprint) {
    return { kind: 'prompt', hash: event.decision.content_fingerprint, provider: event.decision?.attribution?.provider, attemptID: '' }
  }
  return null
}

function sameUser(left, right) {
  const leftUser = left.endpoint_user || left.decision?.endpoint_user || ''
  const rightUser = right.endpoint_user || right.decision?.endpoint_user || ''
  return !leftUser || !rightUser || leftUser === rightUser
}

function canonicalEndpoint(event, identities) {
  const endpoint = typeof event.endpoint_id === 'string' ? event.endpoint_id.trim() : ''
  return identities.get(endpoint.toLowerCase()) || endpoint
}

function compatible(left, right, identities) {
  const leftIdentity = contentIdentity(left)
  const rightIdentity = contentIdentity(right)
  if (!leftIdentity || !rightIdentity) return false
  if (left.event_id === right.event_id) return false
  if (canonicalEndpoint(left, identities) !== canonicalEndpoint(right, identities) || !sameUser(left, right)) return false
  if (leftIdentity.kind !== rightIdentity.kind || leftIdentity.hash !== rightIdentity.hash || leftIdentity.provider !== rightIdentity.provider) return false
  const leftTime = Date.parse(left.occurred_at)
  const rightTime = Date.parse(right.occurred_at)
  return Number.isFinite(leftTime) && Number.isFinite(rightTime) && Math.abs(leftTime - rightTime) <= correlationWindowMs
}

function matchedBrowserEvent(event, networkEvent) {
  const updated = structuredClone(event)
  updated.decision.browser_evidence.correlation_state = 'matched'
  updated.decision.browser_evidence.matched_event_id = networkEvent.event_id
  const attempt = networkEvent.decision?.browser_evidence?.attempt_id
  if (attempt) updated.decision.browser_evidence.matched_attempt_id = attempt
  return updated
}

function ambiguousBrowserEvent(event) {
  const updated = structuredClone(event)
  updated.decision.browser_evidence.correlation_state = 'ambiguous'
  updated.decision.browser_evidence.matched_event_id = ''
  return updated
}

function unmatchedBrowserEvent(event) {
  const updated = structuredClone(event)
  if (updated.decision.browser_evidence.correlation_state === 'pending') {
    updated.decision.browser_evidence.correlation_state = 'unmatched'
  }
  return updated
}

function upsert(events, candidate) {
  const index = events.findIndex((event) => event.event_id === candidate.event_id)
  if (index >= 0) events[index] = candidate
  else events.push(candidate)
}

export function reconcileBrowserEvents(existingEvents, candidate, endpoints = []) {
  const events = existingEvents.map((event) => structuredClone(event))
  const current = structuredClone(candidate)
  const identities = endpointIdentityMap(endpoints)
  if (browserEvidence(current)) {
    const candidates = events.filter((event) => !browserEvidence(event) && compatible(event, current, identities))
    const uniqueDecisionIDs = new Set(candidates.map((event) => event.decision?.id || event.event_id))
    let reconciled = unmatchedBrowserEvent(current)
    if (uniqueDecisionIDs.size === 1 && candidates.length) {
      const latest = candidates.sort((left, right) => left.occurred_at.localeCompare(right.occurred_at)).at(-1)
      reconciled = matchedBrowserEvent(current, latest)
    } else if (uniqueDecisionIDs.size > 1) {
      reconciled = ambiguousBrowserEvent(current)
    }
    upsert(events, reconciled)
    return events
  }

  const matches = events.filter((event) => browserEvidence(event) && compatible(event, current, identities))
  const attemptIDs = new Set(matches.map((event) => event.decision.browser_evidence.attempt_id))
  for (const match of matches) {
    const reconciled = attemptIDs.size === 1 ? matchedBrowserEvent(match, current) : ambiguousBrowserEvent(match)
    upsert(events, reconciled)
  }
  upsert(events, current)
  return events
}

export function correlateBrowserEvent(existingEvents, candidate, endpoints = []) {
  return reconcileBrowserEvents(existingEvents, candidate, endpoints).at(-1)
}
