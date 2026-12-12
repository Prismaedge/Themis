import { endpointUserFor, endpointUserMap } from './identity.mjs'

export function shadowInventory(store) {
  const cutoff = Date.now() - 30 * 24 * 3600_000
  const endpointUsers = endpointUserMap(store.endpoints)
  const groups = new Map()
  for (const event of store.events) {
    const attribution = event.decision.attribution
    if (!attribution.shadow_ai || Date.parse(event.occurred_at) < cutoff) continue
    const serviceName = attribution.service_name || attribution.provider
    const key = `${event.endpoint_id}:${attribution.provider}:${serviceName}`
    const group = groups.get(key) || {
      id: key,
      provider: attribution.provider,
      service_name: serviceName,
      endpoint_id: event.endpoint_id,
      endpoint_user: endpointUserFor(event, endpointUsers),
      channels: new Set(),
      transports: new Set(),
      evidence: new Set(),
      sessions: new Set(),
      confidence: 0,
      events: 0,
      first_seen: event.occurred_at,
      last_seen: event.occurred_at,
    }
    group.channels.add(attribution.channel)
    group.transports.add(event.decision.transport)
    group.evidence.add(attribution.identity_source || attribution.evidence)
    group.sessions.add(event.decision.session_id)
    group.confidence = Math.max(group.confidence, attribution.confidence || 0)
    group.events += 1
    if (event.occurred_at < group.first_seen) group.first_seen = event.occurred_at
    if (event.occurred_at > group.last_seen) group.last_seen = event.occurred_at
    groups.set(key, group)
  }
  return [...groups.values()].map((group) => ({
    ...group,
    channels: [...group.channels].sort(),
    transports: [...group.transports].sort(),
    evidence: [...group.evidence].sort(),
    sessions: group.sessions.size,
    identification: group.evidence.has('mcp_verified_identity') ? 'verified' : group.provider === 'MCP Service' ? 'mcp_detected' : 'identified',
  })).sort((a, b) => b.last_seen.localeCompare(a.last_seen) || b.events - a.events)
}
