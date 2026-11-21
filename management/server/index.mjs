import http from 'node:http'
import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs'
import path from 'node:path'
import { timingSafeEqual, generateKeyPairSync, sign as signPayload, createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dataDir = process.env.ATLAS_DATA_DIR || path.join(root, 'data')
const dataFile = path.join(dataDir, 'store.json')
const distDir = path.join(root, 'dist')
const downloadDir = process.env.ATLAS_DOWNLOAD_DIR || path.join(root, 'downloads')
const port = Number(process.env.ATLAS_MANAGEMENT_PORT || 8787)
const host = process.env.ATLAS_MANAGEMENT_HOST || '127.0.0.1'
const allowedOrigin = process.env.ATLAS_ALLOWED_ORIGIN || ''
const managementToken = process.env.ATLAS_MANAGEMENT_TOKEN || ''
let writeChain = Promise.resolve()

function ensureUpdateKeys() {
  mkdirSync(dataDir, { recursive: true })
  const privatePath = path.join(dataDir, 'agent-update-private.pem')
  const publicPath = path.join(dataDir, 'agent-update-public.pem')
  if (!existsSync(privatePath) || !existsSync(publicPath)) {
    const pair = generateKeyPairSync('ed25519')
    writeFileSync(privatePath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
    writeFileSync(publicPath, pair.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o644 })
  }
  return { privateKeyPem: readFileSync(privatePath, 'utf8'), publicKeyPem: readFileSync(publicPath, 'utf8') }
}
const updateKeys = ensureUpdateKeys()

function agentUpdateManifest() {
  const relativeUrl = '/downloads/agent/atlas-agent.exe'
  const binaryPath = path.join(downloadDir, 'agent', 'atlas-agent.exe')
  const version = process.env.ATLAS_AGENT_VERSION || '0.1.1'
  const sha256 = createHash('sha256').update(readFileSync(binaryPath)).digest('hex')
  const payload = `${version}\n${relativeUrl}\n${sha256}`
  return {
    version, url: relativeUrl, sha256,
    signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
    signature_algorithm: 'ed25519', payload,
  }
}

function signedPolicyManifest(store) {
  const policies = store.policies.map((policy) => ({ id: policy.id, enabled: policy.enabled, action: policy.action }))
  const version = store.policies.reduce((latest, policy) => policy.updated_at > latest ? policy.updated_at : latest, '')
  const payload = `${version}\n${JSON.stringify(policies)}`
  return {
    version, policies, payload,
    signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
    signature_algorithm: 'ed25519',
  }
}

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
    { id: 'secret-egress', name: 'Secret egress protection', category: 'DLP', enabled: true, action: 'observe', scope: 'All endpoints', description: 'Pipelock core and signed secret-detection rules', updated_at: iso(12) },
    { id: 'prompt-injection', name: 'Prompt injection defense', category: 'AI Guardrail', enabled: true, action: 'observe', scope: 'All AI traffic', description: 'Inbound and outbound injection inspection', updated_at: iso(18) },
    { id: 'tool-poisoning', name: 'MCP tool poisoning', category: 'Firewall', enabled: true, action: 'observe', scope: 'MCP sessions', description: 'Tool description, drift, and provenance controls', updated_at: iso(24) },
    { id: 'pii-redaction', name: 'PII redaction', category: 'Presidio', enabled: true, action: 'observe', scope: 'Outbound prompts', description: 'Redact detected PII before external delivery', updated_at: iso(35) },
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
    if (!existing.messages.some((message) => message.source_id === d.id && message.direction === d.direction)) {
      existing.messages.push({ id: event.event_id, source_id: d.id, direction: d.direction, occurred_at: event.occurred_at, verdict: d.verdict, content: event.redacted_text || '[Metadata retained; conversation content export disabled]' })
    }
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

function registerEndpoint(store, enrollment) {
  store.endpoints ||= []
  const existing = store.endpoints.find((endpoint) => endpoint.id === enrollment.endpoint_id)
  const endpoint = existing || { id: enrollment.endpoint_id }
  endpoint.hostname = enrollment.hostname || endpoint.hostname || enrollment.endpoint_id
  endpoint.user = enrollment.user || endpoint.user || 'Unassigned'
  endpoint.os = enrollment.os || endpoint.os || 'Windows'
  endpoint.version = enrollment.version || endpoint.version || 'unknown'
  endpoint.status = enrollment.status === 'ok' ? 'online' : (enrollment.status || 'online')
  endpoint.coverage = enrollment.coverage || endpoint.coverage || 'Inspection API connected'
  endpoint.last_seen = enrollment.last_seen || new Date().toISOString()
  endpoint.policy = enrollment.policy_hash ? `sha256:${enrollment.policy_hash.slice(0, 12)}` : (endpoint.policy || 'Unknown')
  if (!existing) store.endpoints.push(endpoint)
  return endpoint
}

function behaviorAnalytics(store) {
  const recent = store.events.filter((event) => Date.parse(event.occurred_at) >= Date.now() - 24 * 3600_000)
  const groups = new Map()
  for (const event of recent) {
    const provider = event.decision.attribution.provider
    const key = `${event.endpoint_id}:${provider}`
    const group = groups.get(key) || { endpoint_id: event.endpoint_id, provider, events: 0, blocked: 0, redactions: 0, sessions: new Set(), shadow_ai: false, last_seen: event.occurred_at }
    group.events += 1
    if (event.decision.verdict === 'block') group.blocked += 1
    if (event.decision.verdict === 'redact') group.redactions += 1
    group.sessions.add(event.decision.session_id)
    group.shadow_ai ||= event.decision.attribution.shadow_ai
    if (event.occurred_at > group.last_seen) group.last_seen = event.occurred_at
    groups.set(key, group)
  }
  return [...groups.values()].map((group) => {
    const reasons = []
    let score = 0
    if (group.blocked) { score += Math.min(50, group.blocked * 15); reasons.push(`${group.blocked} blocked flow(s)`) }
    if (group.redactions) { score += Math.min(25, group.redactions * 8); reasons.push(`${group.redactions} redaction(s)`) }
    if (group.shadow_ai) { score += 10; reasons.push('Shadow AI provider') }
    if (group.sessions.size >= 10) { score += 10; reasons.push('Elevated session volume') }
    return {
      endpoint_id: group.endpoint_id, provider: group.provider, score: Math.min(100, score),
      risk: score >= 50 ? 'high' : score >= 20 ? 'medium' : 'low', reasons,
      events: group.events, blocked: group.blocked, redactions: group.redactions,
      sessions: group.sessions.size, last_seen: group.last_seen,
    }
  }).sort((a, b) => b.score - a.score || b.last_seen.localeCompare(a.last_seen))
}

function bootstrap(store) {
  const resolved = new Map((store.resolved_incidents || []).map((i) => [i.event_id, i]))
  return {
    updated_at: store.updated_at,
    metrics: metrics(store),
    behavior: behaviorAnalytics(store),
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
  if (allowedOrigin) res.setHeader('Access-Control-Allow-Origin', allowedOrigin)
  res.setHeader('Access-Control-Allow-Headers', 'content-type, authorization')
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS')
  res.setHeader('Cache-Control', 'no-store')
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Referrer-Policy', 'no-referrer')
}

function json(res, status, value) {
  res.writeHead(status, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(value))
}

function sameSecret(actual) {
  const expectedBytes = Buffer.from(managementToken)
  const actualBytes = Buffer.from(actual)
  return expectedBytes.length === actualBytes.length && timingSafeEqual(expectedBytes, actualBytes)
}

function authorized(req) {
  if (!managementToken) return true
  const authorization = req.headers.authorization || ''
  if (authorization.startsWith('Bearer ')) return sameSecret(authorization.slice(7))
  if (authorization.startsWith('Basic ')) {
    const decoded = Buffer.from(authorization.slice(6), 'base64').toString('utf8')
    const separator = decoded.indexOf(':')
    return separator >= 0 && decoded.slice(0, separator) === 'atlas' && sameSecret(decoded.slice(separator + 1))
  }
  return false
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

async function serveStatic(res, pathname) {
  const requested = decodeURIComponent(pathname)
  const relative = requested === '/' ? 'index.html' : requested.replace(/^\/+/, '')
  let filename = path.resolve(distDir, relative)
  if (filename !== distDir && !filename.startsWith(`${distDir}${path.sep}`)) { json(res, 403, { error: 'forbidden' }); return }
  if (!path.extname(filename)) filename = path.join(distDir, 'index.html')
  try {
    const content = await readFile(filename)
    const extension = path.extname(filename)
    const contentTypes = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2' }
    res.writeHead(200, { 'Content-Type': contentTypes[extension] || 'application/octet-stream' })
    res.end(content)
  } catch {
    json(res, 404, { error: 'not found' })
  }
}

async function serveDownload(res, pathname) {
  const name = path.basename(decodeURIComponent(pathname))
  const filename = path.join(downloadDir, name)
  try {
    const content = await readFile(filename)
    res.writeHead(200, {
      'Content-Type': name.endsWith('.cer') ? 'application/x-x509-ca-cert' : 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${name}"`,
      'Content-Length': content.length,
    })
    res.end(content)
  } catch {
    json(res, 404, { error: 'download not found' })
  }
}

const server = http.createServer(async (req, res) => {
  cors(res)
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return }
  const url = new URL(req.url, `http://${req.headers.host}`)
  try {
    if (req.method === 'GET' && url.pathname === '/api/health') { json(res, 200, { status: 'ok', service: 'atlas-management' }); return }
    if (!authorized(req)) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Atlas Management", charset="UTF-8"')
      json(res, 401, { error: 'unauthorized' }); return
    }
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') { json(res, 405, { error: 'method not allowed' }); return }
      if (url.pathname.startsWith('/downloads/')) await serveDownload(res, url.pathname)
      else await serveStatic(res, url.pathname)
      return
    }
    if (req.method === 'GET' && url.pathname === '/api/agent/update-key') {
      res.writeHead(200, { 'Content-Type': 'application/x-pem-file' })
      res.end(updateKeys.publicKeyPem); return
    }
    if (req.method === 'GET' && url.pathname === '/api/agent/manifest') { json(res, 200, agentUpdateManifest()); return }
    const store = await load()
    if (req.method === 'GET' && url.pathname === '/api/policies/signed') { json(res, 200, signedPolicyManifest(store)); return }
    if (req.method === 'GET' && url.pathname === '/api/bootstrap') { json(res, 200, bootstrap(store)); return }
    if (req.method === 'POST' && url.pathname === '/api/endpoints/heartbeat') {
      const heartbeat = await body(req)
      if (!heartbeat.endpoint_id) { json(res, 400, { error: 'endpoint_id is required' }); return }
      const endpoint = registerEndpoint(store, heartbeat)
      await persist(store)
      json(res, 202, { accepted: true, endpoint_id: endpoint.id }); return
    }
    if (req.method === 'POST' && url.pathname === '/api/events') {
      const event = await body(req)
      if (!event.event_id || !event.endpoint_id || !event.decision?.verdict || !event.decision?.attribution?.provider) { json(res, 400, { error: 'event_id, endpoint_id, decision.verdict and provider are required' }); return }
      if (store.events.some((item) => item.event_id === event.event_id)) { json(res, 200, { accepted: true, duplicate: true }); return }
      store.events.push(event)
      registerEndpoint(store, { endpoint_id: event.endpoint_id, last_seen: event.occurred_at, policy_hash: event.policy_hash, coverage: `${String(event.decision.transport).toUpperCase()} mediated inspection` })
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

server.listen(port, host, () => console.log(`Atlas Management listening on http://${host}:${port}`))
