// Conversation history contains decoded, redacted messages only. Connection and
// discovery telemetry remains available through events, Shadow AI, and Behavior.
export function buildConversations(events) {
  const groups = new Map()
  for (const event of events) {
    const decision = event.decision || {}
    if (typeof event.redacted_text !== 'string' || !event.redacted_text.trim() || !decision.session_id) continue
    const key = `${event.endpoint_id}\0${decision.session_id}`
    const existing = groups.get(key) || {
      id: decision.session_id, provider: decision.attribution.provider, endpoint_id: event.endpoint_id,
      started_at: event.occurred_at, last_seen: event.occurred_at, messages: [], verdicts: [], messageIndex: new Map(),
    }
    const messageKey = `${decision.id}\0${decision.direction}`
    const message = existing.messageIndex.get(messageKey)
    if (!message) {
      const normalized = { id: event.event_id, source_id: decision.id, direction: decision.direction, occurred_at: event.occurred_at, verdict: decision.verdict, content: event.redacted_text }
      existing.messageIndex.set(messageKey, normalized)
      existing.messages.push(normalized)
    } else if (event.occurred_at >= message.occurred_at) {
      Object.assign(message, { id: event.event_id, occurred_at: event.occurred_at, verdict: decision.verdict, content: event.redacted_text })
    }
    existing.verdicts.push(decision.verdict)
    if (event.occurred_at < existing.started_at) existing.started_at = event.occurred_at
    if (event.occurred_at > existing.last_seen) existing.last_seen = event.occurred_at
    groups.set(key, existing)
  }
  return [...groups.values()].map(({ messageIndex, ...conversation }) => conversation).sort((a, b) => b.last_seen.localeCompare(a.last_seen))
}
