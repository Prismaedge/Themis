import { createHash } from 'node:crypto'

const MAX_CONTENT = 64_000
const idPattern = /^[A-Za-z0-9_.:-]{1,160}$/
const endpointPattern = /^[A-Za-z0-9_.-]{1,80}$/
const redactions = [
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, '[PRIVATE_KEY_REDACTED]'],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, '[AWS_ACCESS_KEY_REDACTED]'],
  [/\bAIza[A-Za-z0-9_-]{30,}\b/g, '[GOOGLE_API_KEY_REDACTED]'],
  [/\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g, '[API_TOKEN_REDACTED]'],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, 'Bearer [TOKEN_REDACTED]'],
  [/\b(api[_ -]?key|access[_ -]?token|auth[_ -]?token|password|secret|client[_ -]?secret)\b(\s*[:=]\s*)(["']?)[^\s,;"']{4,}\3/gi, '$1$2[SECRET_REDACTED]'],
  [/^(authorization|cookie|set-cookie)\s*:.*$/gim, '$1: [CREDENTIALS_REDACTED]'],
  [/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[EMAIL_REDACTED]'],
  [/\b[A-Z]{1,2}[0-9]{6}\([0-9A]\)/gi, '[HKID_REDACTED]'],
]

export function redactImportedContent(value) {
  let text = value
  for (const [pattern, replacement] of redactions) text = text.replace(pattern, replacement)
  if (text.length > MAX_CONTENT) text = `${text.slice(0, MAX_CONTENT)}\n[Content truncated by Themis HAR import]`
  return text
}

function requiredString(value, pattern, name) {
  if (typeof value !== 'string' || !pattern.test(value)) throw new Error(`${name} is invalid`)
  return value
}

function normalizedEvent(message) {
  if (!message || typeof message !== 'object' || Array.isArray(message)) throw new Error('message must be an object')
  const eventID = requiredString(message.event_id, /^evt-(?:gemini|copilot)-[a-f0-9]{24}$/, 'event_id')
  const endpointID = requiredString(message.endpoint_id, endpointPattern, 'endpoint_id')
  if (typeof message.occurred_at !== 'string' || !Number.isFinite(Date.parse(message.occurred_at))) throw new Error('occurred_at is invalid')
  const occurredAt = new Date(message.occurred_at).toISOString()
  const decision = message.decision
  if (!decision || typeof decision !== 'object') throw new Error('decision is required')
  const sourceID = requiredString(decision.id, idPattern, 'decision.id')
  const sessionID = requiredString(decision.session_id, idPattern, 'decision.session_id')
  if (!['inbound', 'outbound'].includes(decision.direction)) throw new Error('decision.direction is invalid')
  const evidence = decision.attribution?.evidence
  const provider = decision.attribution?.provider
  const profile = provider === 'Gemini'
    ? { prefix: 'gemini', evidence: ['har:hNvQHb', 'har:processSession'], transport: 'http', note: 'Offline HAR history import; redacted before storage' }
    : provider === 'Microsoft Copilot'
      ? { prefix: 'copilot', evidence: ['har:signalR'], transport: 'websocket', note: 'Offline Copilot SignalR HAR import; redacted before storage' }
      : undefined
  if (!profile || !profile.evidence.includes(evidence)) throw new Error('only confirmed Gemini and Copilot history imports are supported')
  if (typeof message.redacted_text !== 'string' || !message.redacted_text.trim()) throw new Error('redacted_text is required')
  const content = redactImportedContent(message.redacted_text)
  const expectedID = `evt-${profile.prefix}-${createHash('sha256').update(`${sessionID}\0${sourceID}\0${decision.direction}\0${content}`).digest('hex').slice(0, 24)}`
  if (eventID !== expectedID) throw new Error('event_id does not match the normalized message')
  return {
    event_id: eventID,
    endpoint_id: endpointID,
    occurred_at: occurredAt,
    decision: {
      id: sourceID,
      session_id: sessionID,
      verdict: 'allow',
      transport: profile.transport,
      direction: decision.direction,
      created_at: occurredAt,
      attribution: { provider, channel: 'web_browser', evidence, confidence: 1, shadow_ai: false },
      findings: [],
      coverage: { mediated: true, content_inspected: true, note: profile.note },
    },
    redacted_text: content,
  }
}

export function stageConversationImport(store, payload) {
  if (!payload || !Array.isArray(payload.messages) || payload.messages.length < 1 || payload.messages.length > 500) throw new Error('messages must contain between 1 and 500 events')
  // Validate the complete batch before mutating the store, making imports atomic.
  const normalized = payload.messages.map(normalizedEvent)
  const batchIDs = new Set()
  let duplicates = 0
  const accepted = []
  for (const event of normalized) {
    if (batchIDs.has(event.event_id) || store.events.some((item) => item.event_id === event.event_id)) {
      duplicates += 1
      continue
    }
    batchIDs.add(event.event_id)
    accepted.push(event)
  }
  store.events.push(...accepted)
  return { imported: accepted.length, duplicates }
}
