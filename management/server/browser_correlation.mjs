import { endpointIdentityMap } from './identity.mjs'

const correlationWindowMs = 15 * 60_000
const correlationClockSkewMs = 5_000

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
  // Override receipts are audit metadata, never provider network primaries.
  if (event?.decision?.policy_override) return null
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

function chronologyCompatible(browserEvent, networkEvent) {
  const browser = browserEvidence(browserEvent)
  const captured = Date.parse(browser.captured_at || '')
  const observed = Date.parse(browserEvent.occurred_at)
  const capturedAt = Number.isFinite(captured) ? captured : observed
  const networkAt = Date.parse(networkEvent.occurred_at)
  // Browser capture expresses intent before provider encoding/submission. An
  // earlier network event can be history or another action, never this attempt's
  // provider request; permit only a small cross-service clock skew.
  return Number.isFinite(capturedAt) && Number.isFinite(networkAt) && networkAt + correlationClockSkewMs >= capturedAt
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
  if (!Number.isFinite(leftTime) || !Number.isFinite(rightTime) || Math.abs(leftTime - rightTime) > correlationWindowMs) return false
  if (browserEvidence(left) && !browserEvidence(right)) return chronologyCompatible(left, right)
  if (browserEvidence(right) && !browserEvidence(left)) return chronologyCompatible(right, left)
  return true
}

function correlationGroup(event, identities) {
  const identity = contentIdentity(event)
  if (!identity || !identity.hash) return ''
  return `${canonicalEndpoint(event, identities)}\0${identity.provider}\0${identity.kind}\0${identity.hash}`
}

function relatedEvents(events, current, browser, identities) {
  const group = correlationGroup(current, identities)
  if (!group) return []
  return events.filter((event) => Boolean(browserEvidence(event)) === browser && correlationGroup(event, identities) === group && compatible(event, current, identities))
}

function matchedBrowserEvent(event, networkEvent) {
  const updated = structuredClone(event)
  updated.decision.browser_evidence.correlation_state = 'matched'
  updated.decision.browser_evidence.matched_event_id = networkEvent.event_id
  updated.decision.browser_evidence.matched_attempt_id = ''
  return updated
}

function supersededBrowserEvent(event, networkEvent, primary) {
  const updated = structuredClone(event)
  updated.decision.browser_evidence.correlation_state = 'superseded'
  updated.decision.browser_evidence.matched_event_id = networkEvent.event_id
  updated.decision.browser_evidence.matched_attempt_id = primary.decision.browser_evidence.attempt_id
  return updated
}

function ambiguousBrowserEvent(event) {
  const updated = structuredClone(event)
  updated.decision.browser_evidence.correlation_state = 'ambiguous'
  updated.decision.browser_evidence.matched_event_id = ''
  updated.decision.browser_evidence.matched_attempt_id = ''
  return updated
}

function unmatchedBrowserEvent(event) {
  const updated = structuredClone(event)
  if (updated.decision.browser_evidence.correlation_state === 'pending') {
    updated.decision.browser_evidence.correlation_state = 'unmatched'
  }
  updated.decision.browser_evidence.matched_event_id = ''
  updated.decision.browser_evidence.matched_attempt_id = ''
  return updated
}

function latestBrowserEvent(matches, networkEvent) {
  const networkTime = Date.parse(networkEvent.occurred_at)
  const beforeNetwork = matches.filter((event) => Date.parse(event.occurred_at) <= networkTime)
  return [...(beforeNetwork.length ? beforeNetwork : matches)].sort((left, right) => left.occurred_at.localeCompare(right.occurred_at) || left.event_id.localeCompare(right.event_id)).at(-1)
}

function resolveBrowserMatches(matches, networkEvent, networkCandidates, identities) {
  if (!matches.length) return []
  // More than one provider decision with the same identity remains ambiguous.
  // Only the single-decision case gets a deterministic primary observation.
  const ambiguous = matches.some((match) => {
    const decisionIDs = new Set([networkEvent.decision?.id || networkEvent.event_id])
    for (const candidate of networkCandidates) {
      if (compatible(candidate, match, identities)) decisionIDs.add(candidate.decision?.id || candidate.event_id)
    }
    return decisionIDs.size > 1
  })
  if (ambiguous) return matches.map(ambiguousBrowserEvent)
  const primary = latestBrowserEvent(matches, networkEvent)
  return matches.map((event) => event.event_id === primary.event_id ? matchedBrowserEvent(event, networkEvent) : supersededBrowserEvent(event, networkEvent, primary))
}

function upsert(events, candidate) {
  const index = events.findIndex((event) => event.event_id === candidate.event_id)
  if (index >= 0) events[index] = candidate
  else events.push(candidate)
}

export function reconcileBrowserEvents(existingEvents, candidate, endpoints = []) {
  const events = existingEvents.map((event) => structuredClone(event))
  let current = structuredClone(candidate)
  const identities = endpointIdentityMap(endpoints)
  if (browserEvidence(current)) {
    const candidates = relatedEvents(events, current, false, identities)
    const uniqueDecisionIDs = new Set(candidates.map((event) => event.decision?.id || event.event_id))
    if (uniqueDecisionIDs.size === 1 && candidates.length) {
      const network = [...candidates].sort((left, right) => left.occurred_at.localeCompare(right.occurred_at) || left.event_id.localeCompare(right.event_id)).at(-1)
      const all = [...events, current]
      const matches = relatedEvents(all, network, true, identities)
      const networkCandidates = relatedEvents(all, network, false, identities)
      const resolved = resolveBrowserMatches(matches, network, networkCandidates, identities)
      for (const item of resolved) {
        if (item.event_id === current.event_id) current = item
        else upsert(events, item)
      }
    } else if (uniqueDecisionIDs.size > 1) {
      current = ambiguousBrowserEvent(current)
    } else {
      current = unmatchedBrowserEvent(current)
    }
    upsert(events, current)
    return events
  }

  const all = [...events, current]
  const matches = relatedEvents(events, current, true, identities)
  const networkCandidates = relatedEvents(all, current, false, identities)
  for (const match of resolveBrowserMatches(matches, current, networkCandidates, identities)) upsert(events, match)
  upsert(events, current)
  return events
}

// Rebuild correlation deterministically on startup. This repairs historical
// ambiguous Ask/resubmit rows while leaving genuinely ambiguous multi-network
// identities untouched. Original event order and all audit events are retained.
export function reconcileBrowserEventHistory(existingEvents, endpoints = []) {
  const events = existingEvents.map((event) => structuredClone(event))
  const identities = endpointIdentityMap(endpoints)
  for (const event of events) {
    if (!browserEvidence(event)) continue
    event.decision.browser_evidence.correlation_state = 'unmatched'
    event.decision.browser_evidence.matched_event_id = ''
    event.decision.browser_evidence.matched_attempt_id = ''
  }
  const networks = events.filter((event) => !browserEvidence(event) && contentIdentity(event))
    .sort((left, right) => left.occurred_at.localeCompare(right.occurred_at) || left.event_id.localeCompare(right.event_id))
  for (const network of networks) {
    const matches = relatedEvents(events, network, true, identities)
    const networkCandidates = relatedEvents(events, network, false, identities)
    for (const match of resolveBrowserMatches(matches, network, networkCandidates, identities)) upsert(events, match)
  }
  return events
}

export function correlateBrowserEvent(existingEvents, candidate, endpoints = []) {
  return reconcileBrowserEvents(existingEvents, candidate, endpoints).find((event) => event.event_id === candidate.event_id)
}
