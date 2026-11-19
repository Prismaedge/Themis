import http from 'node:http'
import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dataDir = path.join(root, 'data')
const dataFile = path.join(dataDir, 'store.json')
const port = Number(process.env.ATLAS_MANAGEMENT_PORT || 8787)
const allowedOrigin = process.env.ATLAS_ALLOWED_ORIGIN || '*'
let writeChain = Promise.resolve()

const now = Date.now()
const iso = (minutesAgo) => new Date(now - minutesAgo * 60_000).toISOString()
const decision = (id, provider, verdict, kind, minutes, transport = 'http') => ({
  event_id: `evt-${id}`,
  endpoint_id: `WIN11-${['A17', 'B04', 'C22', 'D09'][id % 4]}`,
  occurred_at: iso(minutes),
  policy_hash: 'sha256:7f3a91c2',
  decision: {
    id: `flow-${id}`, session_id: `session-${provider.toLowerCase().replaceAll(' ', '-')}-${Math.floor(id / 3)}`,
    verdict, transport, direction: 'outbound', created_at: iso(minutes),
    attribution: { provider, channel: id % 2 ? 'web_or_api' : 'installed_application', evidence: id % 2 ? 'destination' : 'process+destination', confidence: 0.98, shadow_ai: provider === 'DeepSeek' || provider === 'Kimi' },
    findings: kind ? [{ source: kind === 'pii' ? 'presidio' : 'pipelock', kind, rule_id: kind === 'pii' ? 'PERSON' : `atlas-${kind}`, severity: 'high', action: verdict, description: 'Sensitive content detected; source text withheld' }] : [],
    coverage: { mediated: true, content_inspected: true },
  },
  redacted_text: kind ? 'Customer [PERSON] details were withheld from the AI provider.' : '',
})

const seed = () => ({
  version: 1,
  updated_at: new Date(now).toISOString(),
  events: [
    decision(1, 'Gemini', 'allow', '', 2), decision(2, 'Microsoft Copilot', 'block', 'secret_or_dlp', 8),
    decision(3, 'DeepSeek', 'redact', 'pii', 14), decision(4, 'Kimi', 'allow', '', 19),
    decision(5, 'Gemini', 'block', 'prompt_injection', 27, 'websocket'), decision(6, 'Microsoft Copilot', 'allow', '', 34),
    decision(7, 'DeepSeek', 'allow', '', 45), decision(8, 'Kimi', 'block', 'tool_poison', 58, 'mcp'),
    decision(9, 'Gemini', 'allow', '', 76), decision(10, 'Microsoft Copilot', 'redact', 'pii', 93),
    decision(11, 'DeepSeek', 'allow', '', 125), decision(12, 'Kimi', 'allow', '', 180),
    decision(13, 'Gemini', 'allow', '', 240), decision(14, 'Microsoft Copilot', 'allow', '', 320),
  ],
  policies: [
    { id: 'secret-egress', name: 'Secret egress protection', category: 'DLP', enabled: true, action: 'block', scope: 'All endpoints', description: 'Pipelock core and signed secret-detection rules', updated_at: iso(12) },
    { id: 'prompt-injection', name: 'Prompt injection defense', category: 'AI Guardrail', enabled: true, action: 'block', scope: 'All AI traffic', description: 'Inbound and outbound injection inspection', updated_at: iso(18) },
    { id: 'tool-poisoning', name: 'MCP tool poisoning', category: 'Firewall', enabled: true, action: 'block', scope: 'MCP sessions', description: 'Tool description, drift, and provenance controls', updated_at: iso(24) },
    { id: 'pii-redaction', name: 'PII redaction', category: 'Presidio', enabled: true, action: 'redact', scope: 'Outbound prompts', description: 'Redact detected PII before external delivery', updated_at: iso(35) },
    { id: 'shadow-ai', name: 'Shadow AI discovery', category: 'Visibility', enabled: true, action: 'observe', scope: 'Unapproved providers', description: 'Attribute browser and installed AI application usage', updated_at: iso(60) },
  ],
  endpoints: [
    { id: 'WIN11-A17', hostname: 'atlas-finance-17', user: 'Maya Chen', os: 'Windows 11 24H2', version: '0.1.0', status: 'online', coverage: 'HTTPS + MCP + WebSocket', last_seen: iso(1), policy: 'Balanced' },
    { id: 'WIN11-B04', hostname: 'atlas-dev-04', user: 'Jon Bell', os: 'Windows 11 24H2', version: '0.1.0', status: 'online', coverage: 'HTTPS + MCP', last_seen: iso(3), policy: 'Strict' },
    { id: 'WIN11-C22', hostname: 'atlas-sales-22', user: 'Aisha Khan', os: 'Windows 11 23H2', version: '0.1.0', status: 'degraded', coverage: 'HTTPS only', last_seen: iso(22), policy: 'Balanced' },
    { id: 'WIN11-D09', hostname: 'atlas-ops-09', user: 'Theo Martin', os: 'Windows 11 24H2', version: '0.1.0', status: 'offline', coverage: 'No recent evidence', last_seen: iso(190), policy: 'Audit' },
  ],
})

async function load() {
  if (!existsSync(dataFile)) {
    const initial = seed()
    await mkdir(dataDir, { recursive: true })
    await writeFile(dataFile, JSON.stringify(initial, null, 2))
    return initial
  }
  return JSON.parse(await readFile(dataFile, 'utf8'))
}

function persist(store) {
  store.updated_at = new Date().toISOString()
  writeChain = writeChain.then(() => writeFile(dataFile, JSON.stringify(store, null, 2)))
  return writeChain
}

function incidentView(event) {
  const finding = event.decision.findings[0]
  return {
    id: `INC-${event.event_id.replace('evt-', '').padStart(4, '0')}`,
    event_id: event.event_id,
    title: finding?.kind === 'prompt_injection' ? 'Prompt injection blocked' : finding?.kind === 'tool_poison' ? 'MCP tool poisoning blocked' : finding?.kind === 'pii' ? 'PII redacted before delivery' : 'Secret egress blocked',
    provider: event.decision.attribution.provider,
    endpoint_id: event.endpoint_id,
    severity: finding?.severity || 'high',
    status: 'open',
    occurred_at: event.occurred_at,
    session_id: event.decision.session_id,
    kind: finding?.kind || 'security',
  }
}

function conversations(store) {
  const groups = new Map()
  for (const event of store.events) {
    const d = event.decision
    const existing = groups.get(d.session_id) || {
      id: d.session_id, provider: d.attribution.provider, endpoint_id: event.endpoint_id,
      started_at: event.occurred_at, last_seen: event.occurred_at, messages: [], verdicts: [],
    }
    existing.messages.push({ id: event.event_id, direction: d.direction, occurred_at: event.occurred_at, verdict: d.verdict, content: event.redacted_text || '[Metadata retained; conversation content export disabled]' })
    existing.verdicts.push(d.verdict)
    if (event.occurred_at < existing.started_at) existing.started_at = event.occurred_at
    if (event.occurred_at > existing.last_seen) existing.last_seen = event.occurred_at
    groups.set(d.session_id, existing)
  }
  return [...groups.values()].sort((a, b) => b.last_seen.localeCompare(a.last_seen))
}

function metrics(store) {
  const recent = store.events.filter((e) => Date.parse(e.occurred_at) >= Date.now() - 24 * 3600_000)
  const shadow = new Set(recent.filter((e) => e.decision.attribution.shadow_ai).map((e) => `${e.endpoint_id}:${e.decision.attribution.provider}`))
  const incidents = store.events.filter((e) => e.decision.verdict === 'block' || e.decision.verdict === 'redact')
  const resolved = new Set((store.resolved_incidents || []).map((i) => i.event_id))
  const hours = Array.from({ length: 12 }, (_, index) => {
    const start = new Date(); start.setMinutes(0, 0, 0); start.setHours(start.getHours() - (11 - index))
    const end = new Date(start); end.setHours(end.getHours() + 1)
    const events = recent.filter((e) => Date.parse(e.occurred_at) >= start.getTime() && Date.parse(e.occurred_at) < end.getTime())
    return { label: start.toLocaleTimeString('en', { hour: '2-digit' }), total: events.length, blocked: events.filter((e) => e.decision.verdict === 'block').length }
  })
  return {
    mediated_flows: recent.length,
    throughput_per_hour: Math.round((recent.length / 24) * 10) / 10,
    open_incidents: incidents.filter((e) => !resolved.has(e.event_id)).length,
    blocked: recent.filter((e) => e.decision.verdict === 'block').length,
    shadow_ai: shadow.size,
    protected_endpoints: store.endpoints.filter((e) => e.status === 'online').length,
    redactions: recent.filter((e) => e.decision.verdict === 'redact').length,
    series: hours,
  }
}

function bootstrap(store) {
  const resolved = new Map((store.resolved_incidents || []).map((i) => [i.event_id, i]))
  return {
    updated_at: store.updated_at,
    metrics: metrics(store),
    events: [...store.events].sort((a, b) => b.occurred_at.localeCompare(a.occurred_at)),
    incidents: store.events.filter((e) => e.decision.verdict === 'block' || e.decision.verdict === 'redact').map(incidentView).map((i) => resolved.get(i.event_id) || i),
    policies: store.policies,
    endpoints: store.endpoints,
    conversations: conversations(store),
    integrations: [
      { name: 'Pipelock core', status: 'active', detail: 'HTTP, MCP, WebSocket mediation and signed rules' },
      { name: 'AI Firewall', status: 'ready', detail: 'Privacy-safe event analysis adapter' },
      { name: 'AI Guardrail', status: 'ready', detail: 'Configurable inline verdict endpoint' },
      { name: 'Microsoft Presidio', status: 'ready', detail: 'PII detection and local redaction adapter' },
    ],
  }
}

function cors(res) {
  res.setHeader('Access-Control-Allow-Origin', allowedOrigin)
  res.setHeader('Access-Control-Allow-Headers', 'content-type, authorization')
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS')
  res.setHeader('Cache-Control', 'no-store')
}

function json(res, status, value) {
  res.writeHead(status, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(value))
}

async function body(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > 1_048_576) throw new Error('request too large')
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')
}

const server = http.createServer(async (req, res) => {
  cors(res)
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return }
  const url = new URL(req.url, `http://${req.headers.host}`)
  if (!url.pathname.startsWith('/api/')) { json(res, 404, { error: 'not found' }); return }
  try {
    const store = await load()
    if (req.method === 'GET' && url.pathname === '/api/health') { json(res, 200, { status: 'ok', service: 'atlas-management' }); return }
    if (req.method === 'GET' && url.pathname === '/api/bootstrap') { json(res, 200, bootstrap(store)); return }
    if (req.method === 'POST' && url.pathname === '/api/events') {
      const event = await body(req)
      if (!event.event_id || !event.endpoint_id || !event.decision?.verdict || !event.decision?.attribution?.provider) { json(res, 400, { error: 'event_id, endpoint_id, decision.verdict and provider are required' }); return }
      if (store.events.some((item) => item.event_id === event.event_id)) { json(res, 200, { accepted: true, duplicate: true }); return }
      store.events.push(event)
      await persist(store)
      json(res, 202, { accepted: true, event_id: event.event_id }); return
    }
    const policyMatch = url.pathname.match(/^\/api\/policies\/([a-z0-9-]+)$/)
    if (req.method === 'PATCH' && policyMatch) {
      const patch = await body(req)
      const policy = store.policies.find((p) => p.id === policyMatch[1])
      if (!policy) { json(res, 404, { error: 'policy not found' }); return }
      if (typeof patch.enabled !== 'boolean' && !['block', 'redact', 'observe'].includes(patch.action)) { json(res, 400, { error: 'provide enabled or a valid action' }); return }
      if (typeof patch.enabled === 'boolean') policy.enabled = patch.enabled
      if (['block', 'redact', 'observe'].includes(patch.action)) policy.action = patch.action
      policy.updated_at = new Date().toISOString()
      await persist(store)
      json(res, 200, policy); return
    }
    const incidentMatch = url.pathname.match(/^\/api\/incidents\/(INC-[A-Za-z0-9-]+)\/resolve$/)
    if (req.method === 'POST' && incidentMatch) {
      const incident = bootstrap(store).incidents.find((i) => i.id === incidentMatch[1])
      if (!incident) { json(res, 404, { error: 'incident not found' }); return }
      store.resolved_incidents ||= []
      if (!store.resolved_incidents.some((i) => i.event_id === incident.event_id)) store.resolved_incidents.push({ ...incident, status: 'resolved', resolved_at: new Date().toISOString() })
      await persist(store)
      json(res, 200, { ...incident, status: 'resolved' }); return
    }
    json(res, 404, { error: 'not found' })
  } catch (error) {
    json(res, 500, { error: error instanceof Error ? error.message : 'server error' })
  }
})

server.listen(port, '127.0.0.1', () => console.log(`Atlas Management API listening on http://127.0.0.1:${port}`))
