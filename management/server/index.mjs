import http from 'node:http'
import https from 'node:https'
import { readFile, writeFile, appendFile, mkdir, rename } from 'node:fs/promises'
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync, createReadStream } from 'node:fs'
import readline from 'node:readline'
import path from 'node:path'
import { timingSafeEqual, generateKeyPairSync, sign as signPayload, createHash, createPublicKey } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { stageConversationImport } from './conversation_import.mjs'
import { ensureConnectionProfiles, signedConnectionProfiles, updateConnectionProfile } from './connection_profiles.mjs'
import { shadowInventory } from './shadow_inventory.mjs'
import { buildSessions } from './sessions.mjs'
import { buildBehavior } from './behavior.mjs'
import { getPresidioSettings, updatePresidioSettings } from './presidio_settings.mjs'
import { getGuardrailSettings, updateGuardrailSettings } from './guardrail_settings.mjs'
import { getBrowserSensorSettings, navigationEnforcementForEndpoint, updateBrowserSensorSettings } from './browser_sensor_settings.mjs'
import { channelPolicies, cloneChannelPolicy, createChannelPolicy, deleteChannelPolicy, moveChannelPolicy, signedChannelPolicies, updateChannelPolicy } from './channel_policies.mjs'
import { browserObjects, deleteBrowserObject, saveBrowserObject } from './browser_objects.mjs'
import { deleteIdentityObject, identityAccess, saveIdentityObject, saveManagedApplicationConfig } from './identity_access.mjs'
import { extensionGovernance } from './extension_governance.mjs'
import { canonicalBrowserPolicyForSignature } from './browser_policy.mjs'
import { ensureBrowserSensorPackage, ensurePrivateKey, extensionId } from './browser_sensor_package.mjs'
import { presidioCatalog } from './presidio_entities.mjs'
import { incidentPage } from './incidents.mjs'
import { createProductionStore } from './persistence.mjs'
import { shouldReplaceIntent } from './intent_merge.mjs'
import { numbatMetrics } from './numbat_metrics.mjs'
import { endpointUserFor, endpointUserMap, normalizeEndpointIPs } from './identity.mjs'
import { reconcileBrowserEventHistory, reconcileBrowserEvents } from './browser_correlation.mjs'
import { authenticateSIC, enrollEndpoint, issueActivation, revokeEndpoint, sicSettings, updateSICSettings } from './sic.mjs'
import { SemanticAnalysisBroker } from './semantic_analysis.mjs'
import { getSemanticAnalysisSettings, updateSemanticAnalysisSettings } from './semantic_analysis_settings.mjs'
import { getURLVerdictSettings, lookupURLVerdict, providerStatus, getProviderConfig, updateProviderConfig, updateURLVerdictSettings } from './url_verdict.mjs'
import { ReviewedUrlPublisher } from './reviewed_url_publisher.mjs'
import { handleReviewedURLRequest } from './reviewed_url_routes.mjs'
import { projectReviewedURLLabel } from './reviewed_url_event_projection.mjs'
import { getReviewedPolicyMetadata } from './reviewed_url_classifications.mjs'
import { handleAIFeedbackRequest } from './ai_training_feedback_routes.mjs'
import { normalizeSecurityEvent } from './event_envelope.mjs'
import { URLLabelEnrichmentBroker } from './url_label_enrichment.mjs'
import {
  recordUnknownCandidate,
  urlClassificationEndpointAllowed,
  urlClassificationEndpointAllowlistSize,
} from './url_candidates.mjs'
import { classifyURLEvidence } from './url_classification_gateway.mjs'
import { identifyURLProduct } from './url_product_identity_gateway.mjs'
import { URLClassificationBroker } from './url_classification.mjs'
import { handleURLClassificationRequest } from './url_classification_routes.mjs'
import { buildURLClassificationStatus } from './url_classification_status.mjs'
import { fetchURLEvidence, urlEvidenceHealth } from './url_evidence_client.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dataDir = process.env.THEMIS_DATA_DIR || path.join(root, 'data')
const dataFile = path.join(dataDir, 'store.json')
const distDir = path.join(root, 'dist')
const downloadDir = process.env.THEMIS_DOWNLOAD_DIR || path.join(root, 'downloads')
const port = Number(process.env.THEMIS_MANAGEMENT_PORT || 8787)
const host = process.env.THEMIS_MANAGEMENT_HOST || '127.0.0.1'
const allowedOrigin = process.env.THEMIS_ALLOWED_ORIGIN || ''
const managementToken = process.env.THEMIS_MANAGEMENT_TOKEN || ''
const requireSIC = process.env.THEMIS_REQUIRE_SIC === '1'
const eventsFile = path.join(dataDir, 'events.jsonl')
const productionStore = createProductionStore()
// Overview renders only the latest eight; keep the initial event window bounded.
const maxBootstrapEvents = 200
let cachedStore
let pendingEvents = []
let lastEventCount = 0
let eventLogReady = false
let persistScheduled = false
let writeChain = Promise.resolve()
let projectionRevision = 0
let bootstrapCache = { revision: -1, value: null }
let sessionHistoryCache = { revision: -1, value: null }
let behaviorCache = { key: '', value: null }
let semanticBroker
let reviewedPublisher
let urlClassificationBroker
let urlEvidenceStatus = { enabled: false, status: 'disabled' }

function ensureUpdateKeys() {
  mkdirSync(dataDir, { recursive: true })
  const privatePath = path.join(dataDir, 'agent-update-private.pem')
  const publicPath = path.join(dataDir, 'agent-update-public.pem')
  if (!existsSync(privatePath) || !existsSync(publicPath)) {
    const pair = generateKeyPairSync('ed25519')
    writeFileSync(privatePath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
    writeFileSync(publicPath, pair.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o644 })
  }
  if (process.env.THEMIS_PUBLIC_KEY_DIR) {
    mkdirSync(process.env.THEMIS_PUBLIC_KEY_DIR, { recursive: true })
    writeFileSync(path.join(process.env.THEMIS_PUBLIC_KEY_DIR, 'agent-update-public.pem'), readFileSync(publicPath), { mode: 0o644 })
  }
  return { privateKeyPem: readFileSync(privatePath, 'utf8'), publicKeyPem: readFileSync(publicPath, 'utf8') }
}
const updateKeys = ensureUpdateKeys()

function agentUpdateManifest() {
  const relativeUrl = '/downloads/agent/themis-agent.exe'
  const binaryPath = path.join(downloadDir, 'agent', 'themis-agent.exe')
  const version = process.env.THEMIS_AGENT_VERSION || '0.1.22'
  const sha256 = createHash('sha256').update(readFileSync(binaryPath)).digest('hex')
  const payload = `${version}\n${relativeUrl}\n${sha256}`
  return {
    version, url: relativeUrl, sha256,
    signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
    signature_algorithm: 'ed25519', payload,
  }
}

function signedBrowserSensorManifest(store, version, endpointID = '') {
  const settings = getBrowserSensorSettings(store)
  const verdict = getURLVerdictSettings(store)
  const value = { inspection_failure_mode: settings.inspection_failure_mode, navigation_enforcement_enabled: navigationEnforcementForEndpoint(settings, endpointID), download_enforcement_enabled: settings.download_enforcement_enabled, url_verdict_relay_enabled: verdict.relay_enabled, url_verdict_cache_days: verdict.cache_days, url_verdict_allow_stale: verdict.allow_stale }
  const payload = `${version}\n${JSON.stringify(value)}`
  return {
    browser_sensor: value,
    browser_sensor_payload: payload,
    browser_sensor_signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
  }
}

function signedReviewedVerdictManifest(store, version) {
  const reviewed = getReviewedPolicyMetadata(store)
  const payload = `${version}\n${reviewed.revision}`
  return {
    url_verdict_revision: reviewed.revision,
    url_verdict_revision_payload: payload,
    url_verdict_revision_signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
  }
}

function signedSemanticAnalysisManifest(store, version) {
  const value = getSemanticAnalysisSettings(store)
  const payload = `${version}\n${JSON.stringify(value)}`
  return {
    semantic_analysis: value,
    semantic_analysis_payload: payload,
    semantic_analysis_signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
  }
}

function signedPolicyManifest(store, endpointID = '') {
  const policies = store.policies.map(canonicalBrowserPolicyForSignature)
  const profiles = signedConnectionProfiles(store)
  const channelPolicyValues = signedChannelPolicies(store)
  const version = [...store.policies, ...ensureConnectionProfiles(store), ...channelPolicyValues, getBrowserSensorSettings(store), getSemanticAnalysisSettings(store), getURLVerdictSettings(store), getReviewedPolicyMetadata(store)].reduce((latest, item) => (item.updated_at || '') > latest ? item.updated_at : latest, '')
  const payload = `${version}\n${JSON.stringify(policies)}`
  const profilesPayload = `${version}\n${JSON.stringify(profiles)}`
  const channelPayload = `${version}\n${JSON.stringify(channelPolicyValues)}`
  return {
    version, policies, payload,
    profiles, profiles_payload: profilesPayload,
    channel_policies: channelPolicyValues,
    channel_policies_payload: channelPayload,
    channel_policies_signature: signPayload(null, Buffer.from(channelPayload), updateKeys.privateKeyPem).toString('base64'),
    profiles_signature: signPayload(null, Buffer.from(profilesPayload), updateKeys.privateKeyPem).toString('base64'),
    signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
    ...signedBrowserSensorManifest(store, version, endpointID),
    ...signedSemanticAnalysisManifest(store, version),
    ...signedReviewedVerdictManifest(store, version),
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
    findings: kind ? [{ source: kind === 'pii' ? 'presidio' : 'pipelock', kind, rule_id: kind === 'pii' ? 'PERSON' : `themis-${kind}`, severity: 'high', action: verdict, description: 'Sensitive content detected; source text withheld' }] : [],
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
    { id: 'WIN11-A17', hostname: 'themis-finance-17', user: 'Maya Chen', os: 'Windows 11 24H2', version: '0.1.0', status: 'online', coverage: 'HTTPS + MCP + WebSocket', last_seen: iso(1), policy: 'Balanced' },
    { id: 'WIN11-B04', hostname: 'themis-dev-04', user: 'Jon Bell', os: 'Windows 11 24H2', version: '0.1.0', status: 'online', coverage: 'HTTPS + MCP', last_seen: iso(3), policy: 'Strict' },
    { id: 'WIN11-C22', hostname: 'themis-sales-22', user: 'Aisha Khan', os: 'Windows 11 23H2', version: '0.1.0', status: 'degraded', coverage: 'HTTPS only', last_seen: iso(22), policy: 'Balanced' },
    { id: 'WIN11-D09', hostname: 'themis-ops-09', user: 'Theo Martin', os: 'Windows 11 24H2', version: '0.1.0', status: 'offline', coverage: 'No recent evidence', last_seen: iso(190), policy: 'Audit' },
  ],
})

async function readEventLog() {
  if (!existsSync(eventsFile)) return []
  const events = []
  let invalidRecords = 0
  const input = createReadStream(eventsFile, { encoding: 'utf8' })
  const lines = readline.createInterface({ input, crlfDelay: Infinity })
  for await (const line of lines) {
    if (!line.trim()) continue
    try {
      const event = normalizeSecurityEvent(JSON.parse(line)).event
      if (typeof event.event_id !== 'string' || !event.event_id || !event.decision || typeof event.occurred_at !== 'string') invalidRecords += 1
      else events.push(event)
    } catch {
      // A crash can leave one torn final record. Keep valid history available
      // without logging the malformed payload or preventing service startup.
      invalidRecords += 1
    }
  }
  if (invalidRecords) console.warn(JSON.stringify({ event: 'event_log_recovery', invalid_records: invalidRecords }))
  return events
}

async function writeAtomic(file, content) {
  const temporary = `${file}.${process.pid}.tmp`
  await writeFile(temporary, content)
  await rename(temporary, file)
}

async function load() {
  if (cachedStore) return cachedStore
  let store
  if (!existsSync(dataFile)) {
    store = seed()
    await mkdir(dataDir, { recursive: true })
    await writeAtomic(dataFile, JSON.stringify(store, null, 2))
  } else {
    store = JSON.parse(await readFile(dataFile, 'utf8'))
  }
  const baseEvents = Array.isArray(store.events) ? store.events : []
  const logEvents = await readEventLog()
  const merged = new Map([...baseEvents, ...logEvents].map((event) => [event.event_id, event]))
  const logIDs = new Set(logEvents.map((event) => event.event_id))
  store.events = [...merged.values()]
  if (productionStore) {
    store = await productionStore.load(store)
    pendingEvents = []
  } else {
    pendingEvents = baseEvents.filter((event) => !logIDs.has(event.event_id))
  }
  const reconciled = reconcileBrowserEventHistory(store.events, store.endpoints)
  const correlationUpdates = browserCorrelationUpdates(store.events, reconciled)
  store.events = reconciled
  if (correlationUpdates.length) {
    pendingEvents.push(...correlationUpdates)
    pendingEvents = [...new Map(pendingEvents.map((event) => [event.event_id, event])).values()]
  }
  cachedStore = store
  lastEventCount = store.events.length
  eventLogReady = existsSync(eventsFile)
  if (correlationUpdates.length) schedulePersist()
  return cachedStore
}

function schedulePersist() {
  if (persistScheduled) return
  persistScheduled = true
  writeChain = writeChain.catch(() => {}).then(() => new Promise((resolve) => setTimeout(resolve, 250))).then(async () => {
    const batch = pendingEvents
    pendingEvents = []
    try {
      if (productionStore) {
        await productionStore.save(cachedStore, batch)
        return
      }
      await mkdir(dataDir, { recursive: true })
      // History is durable before metadata is replaced. If the process stops
      // during migration, the old snapshot and append-only log can still merge.
      if (batch.length) {
        const lines = `${batch.map((event) => JSON.stringify(event)).join('\n')}\n`
        if (eventLogReady) await appendFile(eventsFile, lines)
        else await writeFile(eventsFile, lines)
        eventLogReady = true
      }
      // Metadata stays small; event history is appended separately, never rewritten.
      await writeAtomic(dataFile, JSON.stringify({ ...cachedStore, events: [] }, null, 2))
    } catch (error) {
      pendingEvents.unshift(...batch)
      throw error
    } finally {
      persistScheduled = false
      if (pendingEvents.length) schedulePersist()
    }
  })
}

function persist(store) {
  cachedStore = store
  if (store.events.length > lastEventCount) {
    pendingEvents.push(...store.events.slice(lastEventCount))
    lastEventCount = store.events.length
  }
  store.updated_at = new Date().toISOString()
  projectionRevision += 1
  schedulePersist()
  return writeChain
}

const urlLabelBroker = new URLLabelEnrichmentBroker({
  lookup: async (url) => lookupURLVerdict(await load(), { url }),
  persist: async (event) => {
    const current = await load()
    const index = current.events.findIndex((candidate) => candidate.event_id === event.event_id)
    if (index < 0) return
    const updated = { ...current.events[index], url_label: event.url_label }
    current.events[index] = updated
    pendingEvents.push(updated)
    await persist(current)
  },
})

async function reconcileURLLabelEvents(store, { refreshHosts = [] } = {}) {
  if (process.env.THEMIS_URL_LABEL_ENRICHMENT_ENABLED === '0' || !getURLVerdictSettings(store).relay_enabled) return
  try { await urlLabelBroker.reconcile(store.events, { refreshHosts }) } catch { /* enrichment never changes ingestion or the original decision */ }
}

function eventFindingKey(finding) {
  return [finding.source, finding.kind, finding.rule_id, finding.description].join('\u0000')
}

function mergeEventEvidence(existing, incoming) {
  const current = existing.decision
  current.findings ||= []
  const seen = new Set(current.findings.map(eventFindingKey))
  const additions = (incoming.decision.findings || []).filter((finding) => !seen.has(eventFindingKey(finding)))
  const replaceIntent = shouldReplaceIntent(current.intent, incoming.decision.intent)
  if (!additions.length && !(incoming.redacted_text && !existing.redacted_text) && !incoming.decision.coverage?.note?.includes('Server-side') && !replaceIntent) return false
  current.findings.push(...additions)
  if (incoming.redacted_text && !existing.redacted_text) existing.redacted_text = incoming.redacted_text
  if (incoming.decision.coverage?.note?.includes('Server-side')) current.coverage.note = incoming.decision.coverage.note
  if (replaceIntent) current.intent = incoming.decision.intent
  return true
}

function browserCorrelationUpdates(previous, next) {
  const before = new Map()
  for (const event of previous) {
    const evidence = event.decision?.browser_evidence
    if (evidence) before.set(event.event_id, JSON.stringify(evidence))
  }
  return next.filter((event) => {
    const evidence = event.decision?.browser_evidence
    return evidence && before.has(event.event_id) && before.get(event.event_id) !== JSON.stringify(evidence)
  })
}

function metrics(store) {
  const recent = store.events.filter((e) => Date.parse(e.occurred_at) >= Date.now() - 24 * 3600_000)
  const shadow = new Set(recent.filter((e) => e.decision.attribution.shadow_ai).map((e) => `${e.endpoint_id}:${e.decision.attribution.provider}:${e.decision.attribution.service_name || ''}`))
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
    numbat: numbatMetrics(recent),
    series: hours,
  }
}

function registerEndpoint(store, enrollment) {
  store.endpoints ||= []
  const addresses = normalizeEndpointIPs(enrollment.ip_addresses)
  const existing = store.endpoints.find((endpoint) => endpoint.id === enrollment.endpoint_id || endpoint.ip_addresses?.includes(enrollment.endpoint_id))
  const endpoint = existing || { id: enrollment.endpoint_id }
  endpoint.hostname = enrollment.hostname || endpoint.hostname || enrollment.endpoint_id
  endpoint.user = enrollment.user || endpoint.user || 'Unassigned'
  if (enrollment.ip_addresses !== undefined) endpoint.ip_addresses = addresses
  endpoint.os = enrollment.os || endpoint.os || 'Windows'
  endpoint.version = enrollment.version || endpoint.version || 'unknown'
  endpoint.status = enrollment.status === 'ok' ? 'online' : (enrollment.status || 'online')
  endpoint.coverage = enrollment.coverage || endpoint.coverage || 'Inspection API connected'
  endpoint.last_seen = enrollment.last_seen || new Date().toISOString()
  endpoint.policy = enrollment.policy_hash ? `sha256:${enrollment.policy_hash.slice(0, 12)}` : (endpoint.policy || 'Unknown')
  if (!existing) store.endpoints.push(endpoint)
  for (const candidate of store.endpoints) {
    if (candidate !== endpoint && addresses.includes(candidate.id)) {
      candidate.user = endpoint.user
      candidate.alias_of = endpoint.id
      candidate.last_seen = endpoint.last_seen
    }
  }
  return endpoint
}

function ingestEvent(store, event) {
  event = normalizeSecurityEvent(event).event
  if (!event.event_id || !event.endpoint_id || !event.decision?.verdict || !event.decision?.attribution?.provider) throw new Error('event_id, endpoint_id, decision.verdict and provider are required')
  const existing = store.events.find((item) => item.event_id === event.event_id)
  if (existing) {
    if (!mergeEventEvidence(existing, event)) return { status: 200, body: { accepted: true, duplicate: true } }
    const before = store.events
    const reconciled = reconcileBrowserEvents(store.events.filter((item) => item.event_id !== existing.event_id), existing, store.endpoints)
    pendingEvents.push(...browserCorrelationUpdates(before, reconciled))
    store.events = reconciled
    // Append the enriched event version so restart recovery keeps the analysis.
    pendingEvents.push(existing)
    return { status: 202, body: { accepted: true, duplicate: true, enriched: true, event_id: existing.event_id } }
  }
  const before = store.events
  const reconciled = reconcileBrowserEvents(store.events, event, store.endpoints)
  pendingEvents.push(...browserCorrelationUpdates(before, reconciled))
  store.events = reconciled
  registerEndpoint(store, { endpoint_id: event.endpoint_id, last_seen: event.occurred_at, policy_hash: event.policy_hash, coverage: `${String(event.decision.transport).toUpperCase()} mediated inspection` })
  return { status: 202, body: { accepted: true, event_id: event.event_id } }
}

function behaviorAnalytics(store) {
  const recent = store.events.filter((event) => Date.parse(event.occurred_at) >= Date.now() - 24 * 3600_000)
  const endpointUsers = endpointUserMap(store.endpoints)
  const groups = new Map()
  for (const event of recent) {
    const provider = event.decision.attribution.provider
    const key = `${event.endpoint_id}:${provider}`
    const group = groups.get(key) || { endpoint_id: event.endpoint_id, endpoint_user: endpointUserFor(event, endpointUsers), provider, events: 0, blocked: 0, redactions: 0, sessions: new Set(), shadow_ai: false, last_seen: event.occurred_at }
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
      endpoint_id: group.endpoint_id, endpoint_user: group.endpoint_user, provider: group.provider, score: Math.min(100, score),
      risk: score >= 50 ? 'high' : score >= 20 ? 'medium' : 'low', reasons,
      events: group.events, blocked: group.blocked, redactions: group.redactions,
      sessions: group.sessions.size, last_seen: group.last_seen,
    }
  }).sort((a, b) => b.score - a.score || b.last_seen.localeCompare(a.last_seen))
}

function integrationStatus(store) {
  const latest = new Map()
  const counts = new Map()
  for (const event of store.events) {
    for (const finding of event.decision.findings || []) {
      if (finding.kind !== 'analyzer_unavailable' || !['presidio', 'ai_guardrail'].includes(finding.source)) continue
      latest.set(finding.source, !latest.has(finding.source) || event.occurred_at > latest.get(finding.source) ? event.occurred_at : latest.get(finding.source))
      counts.set(finding.source, (counts.get(finding.source) || 0) + 1)
    }
  }
  const withWarning = (name, source, detail, readyStatus = 'ready') => {
    const timestamp = latest.get(source)
    const degraded = timestamp && Date.parse(timestamp) >= Date.now() - 15 * 60_000
    return { name, status: degraded ? 'degraded' : readyStatus, detail: timestamp ? `${detail} Latest analyzer warning: ${timestamp}; ${counts.get(source)} warning(s) retained.` : detail }
  }
  return [
    { name: 'Pipelock central gateway', status: 'active', detail: 'Server-side HTTP, MCP, WebSocket mediation and signed policies' },
    { name: 'AI Firewall', status: 'ready', detail: 'Analyzer-only orchestration, finding correlation, and privacy-safe evidence delivery; no duplicate Pipelock rescanning.' },
    withWarning('AI Guardrail', 'ai_guardrail', 'Independent semantic challenger in observation-only shadow mode; no duplicate Pipelock scanning.', 'shadow'),
    withWarning('Microsoft Presidio', 'presidio', 'PII detection and local redaction adapter.'),
    { name: 'URL category and reputation provider', status: 'configuration required', detail: 'Endpoint adapter available. Configure a trusted provider URL and token in the protected endpoint launcher configuration; category and threat decisions never accept classifications supplied by a web page.' },
    { name: 'Enterprise identity and MDM', status: 'integration required', detail: 'Local users, groups, and managed applications are available. External IdP synchronization and Intune, Jamf, Kandji, JumpCloud, or Workspace ONE deployment require real credentials and administrator consent; no connector is simulated.' },
    { name: 'Migration, sensitivity labels, and emulation', status: 'integration required', detail: 'Check Point migration requires a verified exported schema and never imports DLP implicitly. Purview labels require actual label metadata. File emulation remains unavailable until an emulation backend is configured and validated.' },
  ]
}

function sessionHistory(store) {
  if (sessionHistoryCache.revision !== projectionRevision) sessionHistoryCache = { revision: projectionRevision, value: buildSessions(store.events, endpointUserMap(store.endpoints)) }
  return sessionHistoryCache.value
}

function withoutMessages(items) {
  return items.map(({ messages, ...item }) => item)
}

async function bootstrap(store) {
  if (bootstrapCache.revision === projectionRevision) return bootstrapCache.value
  const endpointUsers = endpointUserMap(store.endpoints)
  const value = {
    updated_at: store.updated_at,
    metrics: metrics(store),
    behavior: behaviorAnalytics(store),
    shadow_ai_inventory: shadowInventory(store),
    events: [...store.events].sort((a, b) => b.occurred_at.localeCompare(a.occurred_at)).slice(0, maxBootstrapEvents).map((event) => ({ ...projectReviewedURLLabel(event, store), endpoint_user: endpointUserFor(event, endpointUsers) })),
    incident_page: incidentPage(store, { status: 'open', page: 1, pageSize: 50 }, projectionRevision),
    policies: store.policies,
    channel_policies: channelPolicies(store),
    browser_objects: browserObjects(store),
    identity_access: identityAccess(store),
    extension_governance: await extensionGovernance(store),
    presidio_settings: getPresidioSettings(store),
    browser_sensor_settings: getBrowserSensorSettings(store),
    url_verdict_settings: getURLVerdictSettings(store),
    guardrail_settings: getGuardrailSettings(store),
    connection_profiles: ensureConnectionProfiles(store),
    endpoints: store.endpoints,
    sessions: withoutMessages(sessionHistory(store)),
    gateway: { proxy_url: process.env.THEMIS_GATEWAY_PROXY || '', ca_download: '/api/gateway/ca', inspection: 'central' },
    integrations: integrationStatus(store),
  }
  bootstrapCache = { revision: projectionRevision, value }
  return value
}

function cors(res) {
  if (allowedOrigin) res.setHeader('Access-Control-Allow-Origin', allowedOrigin)
  res.setHeader('Access-Control-Allow-Headers', 'content-type, authorization, x-themis-endpoint-id, x-themis-timestamp, x-themis-nonce, x-themis-signature')
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS')
  res.setHeader('Cache-Control', 'no-store')
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Referrer-Policy', 'no-referrer')
  res.setHeader('X-Frame-Options', 'DENY')
}

function json(res, status, value) {
  res.writeHead(status, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(value))
}

function ndjson(res, body, filename) {
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Content-Disposition': `attachment; filename="${filename}"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' })
  res.end(body)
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
    return separator >= 0 && decoded.slice(0, separator) === 'themis' && sameSecret(decoded.slice(separator + 1))
  }
  return false
}

function endpointRoute(req, pathname) {
  if (req.method === 'POST' && ['/api/endpoints/enroll', '/api/endpoints/heartbeat', '/api/events', '/api/events/batch', '/api/semantic-analysis/requests', '/api/url-verdict/lookup'].includes(pathname)) return true
  if (req.method === 'POST' && /^\/api\/semantic-analysis\/requests\/[0-9a-fA-F-]{36}\/cancel$/.test(pathname)) return true
  if (req.method === 'GET' && /^\/api\/semantic-analysis\/requests\/[0-9a-fA-F-]{36}$/.test(pathname)) return true
  if (['GET', 'HEAD'].includes(req.method) && pathname === '/downloads/agent/themis-agent.exe') return true
  return req.method === 'GET' && ['/api/policies/signed', '/api/agent/manifest', '/api/agent/update-key', '/api/gateway/ca'].includes(pathname)
}

function endpointAuthorization(req, store, url, endpointID = '', { adminBasic = false } = {}) {
  const hasSICHeaders = ['x-themis-endpoint-id', 'x-themis-timestamp', 'x-themis-nonce', 'x-themis-signature'].some((key) => req.headers[key])
  if (!requireSIC && !hasSICHeaders && authorized(req)) return { ok: true, mode: 'legacy' }
  if (!hasSICHeaders && adminBasic && String(req.headers.authorization || '').startsWith('Basic ') && authorized(req)) return { ok: true, mode: 'admin' }
  const result = authenticateSIC(store, {
    headers: req.headers, method: req.method, target: `${url.pathname}${url.search}`, body: req.themisRawBody || Buffer.alloc(0),
  })
  if (!result.ok) return result
  if (endpointID && result.endpoint_id !== endpointID) return { ok: false, reason: 'SIC endpoint identity does not match payload' }
  return { ...result, mode: 'sic' }
}

async function sharedEndpointAuthorized(req, res, store, url) {
  const authentication = endpointAuthorization(req, store, url, '', { adminBasic: true })
  if (!authentication.ok) {
    json(res, 401, { error: 'endpoint authentication failed' })
    return false
  }
  if (authentication.mode === 'sic') await persist(store)
  return true
}

async function semanticEndpointAuthorized(req, res, store, url) {
  try {
    await rawBody(req)
  } catch {
    json(res, 413, { error: 'semantic analysis request body is too large' })
    return null
  }
  const authentication = endpointAuthorization(req, store, url)
  if (!authentication.ok || authentication.mode !== 'sic') {
    json(res, 401, { error: 'SIC authentication is required for semantic analysis' })
    return null
  }
  await persist(store)
  return authentication
}

async function rawBody(req, maximum = 1_048_576) {
  if (req.themisRawBody !== undefined) return req.themisRawBody
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > maximum) throw new Error('request too large')
    chunks.push(chunk)
  }
  req.themisRawBody = Buffer.concat(chunks)
  return req.themisRawBody
}

async function body(req, maximum = 1_048_576) {
  if (req.themisBody !== undefined) return req.themisBody
  const raw = await rawBody(req, maximum)
  req.themisBody = JSON.parse(raw.toString('utf8') || '{}')
  return req.themisBody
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
  const requested = decodeURIComponent(pathname)
  const relative = requested.startsWith('/downloads/') ? requested.slice('/downloads/'.length) : requested.replace(/^\/+/, '')
  const filename = path.resolve(downloadDir, relative)
  if (filename !== downloadDir && !filename.startsWith(`${downloadDir}${path.sep}`)) { json(res, 403, { error: 'forbidden' }); return }
  const name = path.basename(filename)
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

const requestHandler = async (req, res) => {
  if (req.socket.encrypted) res.setHeader('Strict-Transport-Security', 'max-age=31536000')
  cors(res)
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return }
  const url = new URL(req.url, `http://${req.headers.host}`)
  try {
    if (req.method === 'GET' && url.pathname === '/api/health') {
      json(res, 200, {
        status: 'ok', service: 'themis-management', url_label_enrichment: urlLabelBroker.status(),
        url_classification: {
          collection: {
            enabled: process.env.THEMIS_URL_CLASSIFICATION_ENABLED === '1',
            allowlisted_endpoints: urlClassificationEndpointAllowlistSize(),
          },
          worker: { enabled: process.env.THEMIS_URL_CLASSIFICATION_FETCH_ENABLED === '1' },
          evidence: urlEvidenceStatus,
          jobs: urlClassificationBroker?.summary() || { pending: 0, fetching: 0, analyzing: 0, suggested: 0, abstained: 0, failed: 0, cancelled: 0, approved: 0, rejected: 0 },
        },
      }); return
    }
    if (req.method === 'GET' && url.pathname === '/browser-sensor/public-key') {
      const privateKeyPem = await ensurePrivateKey(dataDir)
      json(res, 200, { id: extensionId(privateKeyPem), public_key: createPublicKey(privateKeyPem).export({ type: 'spki', format: 'der' }).toString('base64'), crx_url: '/browser-sensor/themis-browser-sensor.crx' })
      return
    }
    if (req.method === 'GET' && (url.pathname === '/browser-sensor/manifest.xml' || url.pathname === '/browser-sensor/themis-browser-sensor.crx')) {
      const metadata = await ensureBrowserSensorPackage()
      const isManifest = url.pathname === '/browser-sensor/manifest.xml'
      const content = await readFile(isManifest ? metadata.manifestPath : metadata.crxPath)
      res.writeHead(200, {
        'Content-Type': isManifest ? 'application/xml' : 'application/x-chrome-extension',
        'Content-Length': content.length, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
      })
      res.end(content); return
    }
    if (!authorized(req) && !endpointRoute(req, url.pathname)) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Themis Management", charset="UTF-8"')
      json(res, 401, { error: 'unauthorized' }); return
    }
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') { json(res, 405, { error: 'method not allowed' }); return }
      if (url.pathname === '/downloads/agent/themis-agent.exe') {
        const store = await load()
        if (!await sharedEndpointAuthorized(req, res, store, url)) return
        await serveDownload(res, url.pathname)
      } else if (url.pathname.startsWith('/downloads/')) await serveDownload(res, url.pathname)
      else await serveStatic(res, url.pathname)
      return
    }
    const store = await load()
    if (req.method === 'GET' && url.pathname === '/api/agent/update-key') {
      if (!await sharedEndpointAuthorized(req, res, store, url)) return
      res.writeHead(200, { 'Content-Type': 'application/x-pem-file' })
      res.end(updateKeys.publicKeyPem); return
    }
    if (req.method === 'GET' && url.pathname === '/api/agent/manifest') {
      if (!await sharedEndpointAuthorized(req, res, store, url)) return
      json(res, 200, agentUpdateManifest()); return
    }
    if (req.method === 'GET' && url.pathname === '/api/gateway/ca') {
      if (!await sharedEndpointAuthorized(req, res, store, url)) return
      const caFile = process.env.THEMIS_GATEWAY_CA_FILE || path.join(downloadDir, 'Themis-Gateway-CA.pem')
      try {
        const certificate = await readFile(caFile)
        res.writeHead(200, { 'Content-Type': 'application/x-pem-file', 'Content-Disposition': 'attachment; filename="Themis-Gateway-CA.pem"', 'Content-Length': certificate.length })
        res.end(certificate)
      } catch { json(res, 503, { error: 'gateway CA is not ready; start the central gateway first' }) }
      return
    }
    if (req.method === 'POST' && url.pathname === '/api/endpoints/activations') {
      try {
        const activation = issueActivation(store, await body(req))
        await persist(store)
        json(res, 201, activation); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid activation request' }); return
      }
    }
    if (req.method === 'POST' && url.pathname === '/api/endpoints/enroll') {
      try {
        const enrollment = await body(req)
        const trust = enrollEndpoint(store, enrollment)
        const endpoint = registerEndpoint(store, { ...enrollment, status: 'ok', coverage: 'SIC enrolled; awaiting heartbeat' })
        endpoint.trust = 'established'
        endpoint.sic_key_fingerprint = trust.key_fingerprint
        await persist(store)
        json(res, 201, trust); return
      } catch (error) {
        json(res, 401, { error: error instanceof Error ? error.message : 'endpoint enrollment failed' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/sic/settings') { json(res, 200, sicSettings(store)); return }
    if (req.method === 'PATCH' && url.pathname === '/api/sic/settings') {
      try {
        const settings = updateSICSettings(store, await body(req))
        await persist(store)
        json(res, 200, settings); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid SIC settings' }); return
      }
    }
    const revokeMatch = url.pathname.match(/^\/api\/endpoints\/([A-Za-z0-9_.-]+)\/revoke$/)
    if (req.method === 'POST' && revokeMatch) {
      if (!revokeEndpoint(store, revokeMatch[1])) { json(res, 404, { error: 'endpoint trust not found' }); return }
      const endpoint = store.endpoints.find((item) => item.id === revokeMatch[1])
      if (endpoint) endpoint.trust = 'revoked'
      await persist(store)
      json(res, 200, { revoked: true, endpoint_id: revokeMatch[1] }); return
    }
    if (req.method === 'GET' && url.pathname === '/api/policies/signed') {
      const authentication = endpointAuthorization(req, store, url)
      if (!authentication.ok) { json(res, 401, { error: 'endpoint authentication failed' }); return }
      if (authentication.mode === 'sic') await persist(store)
      json(res, 200, signedPolicyManifest(store, authentication.mode === 'sic' ? authentication.endpoint_id : '')); return
    }
    if (req.method === 'GET' && url.pathname === '/api/bootstrap') { json(res, 200, await bootstrap(store)); return }
    if (req.method === 'GET' && url.pathname === '/api/extensions/status') { json(res, 200, await extensionGovernance(store)); return }
    if (req.method === 'GET' && url.pathname === '/api/behavior') {
      const filters = Object.fromEntries(['provider', 'endpoint_id', 'intent', 'classification', 'destination', 'severity'].map((key) => [key, url.searchParams.get(key) || '']))
      const cacheKey = `${projectionRevision}:${JSON.stringify(filters)}`
      if (behaviorCache.key !== cacheKey) behaviorCache = { key: cacheKey, value: buildBehavior(store.events, filters, endpointUserMap(store.endpoints)) }
      json(res, 200, behaviorCache.value); return
    }
    const historyMatch = url.pathname.match(/^\/api\/(sessions|conversations)\/([^/]+)$/)
    if (req.method === 'GET' && historyMatch) {
      const endpointID = url.searchParams.get('endpoint_id')
      if (!endpointID) { json(res, 400, { error: 'endpoint_id is required' }); return }
      const id = decodeURIComponent(historyMatch[2])
      // Legacy conversation detail is an alias of the canonical Session DTO.
      // It retains the same redacted messages and adds optional Session evidence.
      const record = sessionHistory(store).find((item) => item.id === id && item.endpoint_id === endpointID)
      if (!record) { json(res, 404, { error: 'session not found' }); return }
      json(res, 200, record); return
    }
    if (req.method === 'POST' && url.pathname === '/api/semantic-analysis/requests') {
      const authentication = await semanticEndpointAuthorized(req, res, store, url)
      if (!authentication) return
      let input
      try {
        input = JSON.parse((await rawBody(req)).toString('utf8'))
      } catch {
        json(res, 400, { error: 'invalid semantic analysis JSON' }); return
      }
      if (input?.endpoint_id !== authentication.endpoint_id) { json(res, 401, { error: 'SIC endpoint identity does not match payload' }); return }
      try {
        const result = await semanticBroker.submit(input, authentication.endpoint_id)
        if (result.status === 429) res.setHeader('Retry-After', '30')
        json(res, result.status, result.body); return
      } catch (error) {
        if (error.statusCode === 429) res.setHeader('Retry-After', '30')
        json(res, error.statusCode || 400, { error: error.message }); return
      }
    }
    const semanticCancelMatch = url.pathname.match(/^\/api\/semantic-analysis\/requests\/([0-9a-fA-F-]{36})\/cancel$/)
    if (req.method === 'POST' && semanticCancelMatch) {
      const authentication = await semanticEndpointAuthorized(req, res, store, url)
      if (!authentication) return
      try {
        const result = await semanticBroker.cancel(semanticCancelMatch[1], authentication.endpoint_id)
        json(res, result.status, result.body); return
      } catch (error) {
        json(res, error.statusCode || 400, { error: error.message }); return
      }
    }
    const semanticStatusMatch = url.pathname.match(/^\/api\/semantic-analysis\/requests\/([0-9a-fA-F-]{36})$/)
    if (req.method === 'GET' && semanticStatusMatch) {
      const authentication = await semanticEndpointAuthorized(req, res, store, url)
      if (!authentication) return
      try {
        const result = await semanticBroker.status(semanticStatusMatch[1], authentication.endpoint_id)
        json(res, result.status, result.body); return
      } catch (error) {
        json(res, error.statusCode || 400, { error: error.message }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/semantic-analysis/settings') {
      json(res, 200, getSemanticAnalysisSettings(store)); return
    }
    if (req.method === 'PATCH' && url.pathname === '/api/semantic-analysis/settings') {
      try {
        const settings = updateSemanticAnalysisSettings(store, await body(req))
        await persist(store)
        json(res, 200, settings); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid semantic analysis settings' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/semantic-analysis/summary') {
      json(res, 200, semanticBroker.summary()); return
    }
    if (req.method === 'GET' && url.pathname === '/api/semantic-analysis/results') {
      const limit = Number(url.searchParams.get('limit') || 100)
      if (!Number.isInteger(limit)) { json(res, 400, { error: 'limit must be an integer' }); return }
      const result = semanticBroker.results({ endpointID: url.searchParams.get('endpoint_id') || '', provider: url.searchParams.get('provider') || '', status: url.searchParams.get('status') || '', limit })
      json(res, result.status, result.body); return
    }
    if (req.method === 'POST' && url.pathname === '/api/endpoints/heartbeat') {
      const heartbeat = await body(req)
      if (!heartbeat.endpoint_id) { json(res, 400, { error: 'endpoint_id is required' }); return }
      const authentication = endpointAuthorization(req, store, url, heartbeat.endpoint_id)
      if (!authentication.ok) { json(res, 401, { error: 'endpoint authentication failed' }); return }
      const endpoint = registerEndpoint(store, heartbeat)
      endpoint.last_heartbeat = new Date().toISOString()
      endpoint.policy_status = ['current', 'outdated', 'failed'].includes(heartbeat.policy_status) ? heartbeat.policy_status : 'unknown'
      endpoint.compliance = ['compliant', 'degraded', 'non_compliant', 'unknown'].includes(heartbeat.compliance) ? heartbeat.compliance : 'unknown'
      if (authentication.mode === 'sic') {
        endpoint.trust = 'established'
        endpoint.sic_key_fingerprint = authentication.key_fingerprint
      }
      await persist(store)
      json(res, 202, { accepted: true, endpoint_id: endpoint.id, server_time: new Date().toISOString(), policy_version: signedPolicyManifest(store).version, settings: sicSettings(store) }); return
    }
    if (req.method === 'POST' && url.pathname === '/api/conversations/import') {
      try {
        const payload = await body(req)
        const result = stageConversationImport(store, payload)
        if (result.imported) await persist(store)
        json(res, result.imported ? 202 : 200, { accepted: true, ...result }); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid conversation import' }); return
      }
    }
    if (req.method === 'POST' && url.pathname === '/api/events') {
      let event
      try { event = normalizeSecurityEvent(await body(req)).event } catch { json(res, 400, { error: 'invalid security event envelope' }); return }
      if (!event.event_id || !event.endpoint_id || !event.decision?.verdict || !event.decision?.attribution?.provider) { json(res, 400, { error: 'event_id, endpoint_id, decision.verdict and provider are required' }); return }
      const authentication = endpointAuthorization(req, store, url, event.endpoint_id)
      if (!authentication.ok) { json(res, 401, { error: 'endpoint authentication failed' }); return }
      const result = ingestEvent(store, event)
      await persist(store)
      await reconcileURLLabelEvents(store)
      json(res, result.status, result.body); return
    }
    if (req.method === 'POST' && url.pathname === '/api/events/batch') {
      const batch = await body(req)
      if (!Array.isArray(batch.events) || batch.events.length === 0 || batch.events.length > 1000) { json(res, 400, { error: 'events must contain between 1 and 1000 records' }); return }
      const endpointID = batch.events[0]?.endpoint_id
      if (!endpointID || batch.events.some((event) => event?.endpoint_id !== endpointID)) { json(res, 400, { error: 'one endpoint_id is required per batch' }); return }
      if (batch.events.some((event) => !event.event_id || !event.decision?.verdict || !event.decision?.attribution?.provider)) { json(res, 400, { error: 'event_id, decision.verdict and provider are required for every event' }); return }
      const authentication = endpointAuthorization(req, store, url, endpointID)
      if (!authentication.ok) { json(res, 401, { error: 'endpoint authentication failed' }); return }
      try {
        const results = batch.events.map((event) => ingestEvent(store, event))
        await persist(store)
        await reconcileURLLabelEvents(store)
        json(res, 202, { accepted: true, count: results.length, duplicates: results.filter((result) => result.body.duplicate).length }); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid event batch' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/presidio/catalog') { json(res, 200, presidioCatalog); return }
    if (req.method === 'GET' && url.pathname === '/api/presidio/settings') { json(res, 200, getPresidioSettings(store)); return }
    if (req.method === 'PATCH' && url.pathname === '/api/presidio/settings') {
      try {
        const settings = await updatePresidioSettings(store, await body(req), {
          endpoint: process.env.THEMIS_FIREWALL_CONFIG_URL || 'http://firewall:8765/api/presidio/config', token: managementToken,
        })
        await persist(store)
        json(res, 200, settings); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid Presidio settings' }); return
      }
    }
    if (await handleAIFeedbackRequest(req, res, url, { store, persist, body: (maximum) => body(req, maximum), json, ndjson })) return
    if (await handleReviewedURLRequest(req, res, url, { store, persist, publisher: reviewedPublisher, body: (maximum) => body(req, maximum), json })) return
    if (await handleURLClassificationRequest(req, res, url, {
      store, persist, publisher: reviewedPublisher, recheck: async (host) => lookupURLVerdict(store, { url: `https://${host}/` }),
      runtimeStatus: () => buildURLClassificationStatus({ broker: urlClassificationBroker, evidence: urlEvidenceStatus }),
      retryJob: async (jobID, input) => {
        if (!urlClassificationBroker) throw Object.assign(new Error('URL classification worker is disabled'), { statusCode: 503 })
        return urlClassificationBroker.retry(jobID, input)
      },
      body: (maximum) => body(req, maximum), json,
    })) return
    if (req.method === 'GET' && url.pathname === '/api/url-verdict/settings') { json(res, 200, getURLVerdictSettings(store)); return }
    if (req.method === 'PATCH' && url.pathname === '/api/url-verdict/settings') {
      try {
        const settings = updateURLVerdictSettings(store, await body(req))
        await persist(store)
        json(res, 200, settings); return
      } catch (error) {
        json(res, error.statusCode || 400, { error: error instanceof Error ? error.message : 'invalid URL verdict settings' }); return
      }
    }
    if (req.method === 'POST' && url.pathname === '/api/url-verdict/lookup') {
      try {
        const raw = await rawBody(req)
        if (raw.length > 4096) { json(res, 413, { error: 'URL verdict lookup is too large' }); return }
        const authentication = endpointAuthorization(req, store, url, '', { adminBasic: true })
        if (!authentication.ok) { json(res, 401, { error: 'endpoint authentication failed' }); return }
        if (authentication.mode === 'sic') await persist(store)
        const input = JSON.parse(raw.toString('utf8'))
        const verdict = await lookupURLVerdict(store, input)
        if (process.env.THEMIS_URL_CLASSIFICATION_ENABLED === '1' && authentication.mode === 'sic'
          && urlClassificationEndpointAllowed(authentication.endpoint_id)
          && verdict.categories.length === 1 && verdict.categories[0] === 'unknown') {
          try {
            const recorded = recordUnknownCandidate(store, { url: input.url, endpointID: authentication.endpoint_id, providerVersion: verdict.provider_version })
            if (recorded.changed) {
              void persist(store).catch(() => undefined)
              if (urlClassificationBroker) setImmediate(() => { void urlClassificationBroker.submit(recorded.candidate).catch(() => undefined) })
            }
          } catch { /* candidate collection never changes the verified verdict response */ }
        }
        json(res, 200, verdict); return
      } catch (error) {
        json(res, error.statusCode || 400, { error: error instanceof Error ? error.message : 'URL verdict lookup failed' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/url-verdict/provider/status') {
      try { json(res, 200, await providerStatus(store)) } catch (error) { json(res, error.statusCode || 503, { error: error instanceof Error ? error.message : 'provider unavailable' }) }
      return
    }
    if (req.method === 'GET' && url.pathname === '/api/url-verdict/provider/config') {
      try { json(res, 200, await getProviderConfig(store)) } catch (error) { json(res, error.statusCode || 503, { error: error instanceof Error ? error.message : 'provider configuration unavailable' }) }
      return
    }
    if (req.method === 'PUT' && url.pathname === '/api/url-verdict/provider/config') {
      try { json(res, 200, await updateProviderConfig(store, await body(req))) } catch (error) { json(res, error.statusCode || 503, { error: error instanceof Error ? error.message : 'provider configuration update failed' }) }
      return
    }
    if (req.method === 'GET' && url.pathname === '/api/browser-sensor/settings') { json(res, 200, getBrowserSensorSettings(store)); return }
    if (req.method === 'GET' && url.pathname === '/api/browser-sensor/metadata') {
      const metadata = await ensureBrowserSensorPackage()
      json(res, 200, { id: metadata.id, version: metadata.version, sha256: metadata.sha256, minimum_agent_version: process.env.THEMIS_BROWSER_SENSOR_MIN_AGENT_VERSION || '0.1.18' }); return
    }
    if (req.method === 'PATCH' && url.pathname === '/api/browser-sensor/settings') {
      try {
        const settings = updateBrowserSensorSettings(store, await body(req))
        await persist(store)
        json(res, 200, settings); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid browser sensor settings' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/guardrail/settings') { json(res, 200, getGuardrailSettings(store)); return }
    if (req.method === 'PATCH' && url.pathname === '/api/guardrail/settings') {
      try {
        const settings = await updateGuardrailSettings(store, await body(req), {
          endpoint: process.env.THEMIS_GUARDRAIL_CONFIG_URL || 'http://guardrail:9080/api/guardrail/config', token: managementToken,
        })
        await persist(store)
        json(res, 200, settings); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid Guardrail settings' }); return
      }
    }
    const profileMatch = url.pathname.match(/^\/api\/connection-profiles\/([a-z0-9-]+)$/)
    if (req.method === 'PATCH' && profileMatch) {
      try {
        const profile = updateConnectionProfile(store, profileMatch[1], await body(req))
        if (!profile) { json(res, 404, { error: 'connection profile not found' }); return }
        await persist(store)
        json(res, 200, profile); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid connection profile' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/identity') {
      json(res, 200, identityAccess(store)); return
    }
    const managedApplicationConfigMatch = url.pathname.match(/^\/api\/managed-applications\/config\/([a-z0-9-]+)$/)
    if (req.method === 'PATCH' && managedApplicationConfigMatch) {
      try {
        const input = await body(req)
        const application = saveManagedApplicationConfig(store, managedApplicationConfigMatch[1], input.organization_identifiers)
        if (!application) { json(res, 404, { error: 'managed application not found' }); return }
        await persist(store)
        json(res, 200, application); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid managed application config' }); return
      }
    }
    const identityMatch = url.pathname.match(/^\/api\/identity\/(users|groups|managed-applications)(?:\/([a-z0-9-]+))?$/)
    if (identityMatch && ['POST', 'PATCH', 'DELETE'].includes(req.method || '')) {
      const [, kind, id = ''] = identityMatch
      try {
        if ((req.method === 'POST' && id) || (req.method === 'PATCH' && !id)) { json(res, 400, { error: 'invalid identity object route' }); return }
        if (req.method === 'DELETE') {
          if (!id || !deleteIdentityObject(store, kind, id, channelPolicies(store))) { json(res, 404, { error: 'identity object not found' }); return }
          await persist(store)
          json(res, 200, { deleted: true, id }); return
        }
        const object = saveIdentityObject(store, kind, await body(req), id)
        if (!object) { json(res, 404, { error: 'identity object not found' }); return }
        await persist(store)
        json(res, req.method === 'POST' ? 201 : 200, object); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid identity object' }); return
      }
    }
    if (req.method === 'GET' && url.pathname === '/api/browser-objects') {
      json(res, 200, browserObjects(store)); return
    }
    const browserObjectMatch = url.pathname.match(/^\/api\/browser-objects\/(internal-assets|file-profiles|data-types)(?:\/([a-z0-9-]+))?$/)
    if (browserObjectMatch && ['POST', 'PATCH', 'DELETE'].includes(req.method || '')) {
      const [, kind, id = ''] = browserObjectMatch
      try {
        if (req.method === 'DELETE') {
          if (!id || !deleteBrowserObject(store, kind, id, channelPolicies(store))) { json(res, 404, { error: 'browser object not found' }); return }
          await persist(store)
          json(res, 200, { deleted: true, id }); return
        }
        if ((req.method === 'POST' && id) || (req.method === 'PATCH' && !id)) { json(res, 400, { error: 'invalid browser object route' }); return }
        const object = saveBrowserObject(store, kind, await body(req), id)
        if (!object) { json(res, 404, { error: 'browser object not found' }); return }
        await persist(store)
        json(res, req.method === 'POST' ? 201 : 200, object); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid browser object' }); return
      }
    }
    if (req.method === 'POST' && url.pathname === '/api/channel-policies') {
      try {
        const policy = createChannelPolicy(store, await body(req))
        await persist(store)
        json(res, 201, policy); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid channel policy' }); return
      }
    }
    const channelPolicyMatch = url.pathname.match(/^\/api\/channel-policies\/([a-z0-9-]+)$/)
    const cloneMatch = url.pathname.match(/^\/api\/channel-policies\/([a-z0-9-]+)\/clone$/)
    if (req.method === 'POST' && cloneMatch) {
      try {
        const input = await body(req)
        const policy = cloneChannelPolicy(store, cloneMatch[1], input.position || 'below')
        if (!policy) { json(res, 404, { error: 'channel policy not found' }); return }
        await persist(store)
        json(res, 201, policy); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid clone request' }); return
      }
    }
    const moveMatch = url.pathname.match(/^\/api\/channel-policies\/([a-z0-9-]+)\/move$/)
    if (req.method === 'POST' && moveMatch) {
      try {
        const input = await body(req)
        const policies = moveChannelPolicy(store, moveMatch[1], input.direction, input.target_id || '')
        if (!policies) { json(res, 404, { error: 'channel policy not found' }); return }
        await persist(store)
        json(res, 200, policies); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid move request' }); return
      }
    }
    if (req.method === 'DELETE' && channelPolicyMatch) {
      if (!deleteChannelPolicy(store, channelPolicyMatch[1])) { json(res, 400, { error: 'custom channel policy not found or built-in rule cannot be deleted' }); return }
      await persist(store)
      json(res, 200, { deleted: true, id: channelPolicyMatch[1] }); return
    }
    if (req.method === 'PATCH' && channelPolicyMatch) {
      try {
        const policy = updateChannelPolicy(store, channelPolicyMatch[1], await body(req))
        if (!policy) { json(res, 404, { error: 'channel policy not found' }); return }
        await persist(store)
        json(res, 200, policy); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid channel policy' }); return
      }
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
    if (req.method === 'GET' && url.pathname === '/api/incidents') {
      try {
        const page = Number(url.searchParams.get('page') || 1)
        const pageSize = Number(url.searchParams.get('page_size') || 50)
        if (!Number.isInteger(page) || !Number.isInteger(pageSize)) { json(res, 400, { error: 'page and page_size must be integers' }); return }
        json(res, 200, incidentPage(store, { status: url.searchParams.get('status') || 'open', query: url.searchParams.get('query') || '', page, pageSize }, projectionRevision)); return
      } catch (error) {
        json(res, 400, { error: error instanceof Error ? error.message : 'invalid incident query' }); return
      }
    }
    const incidentMatch = url.pathname.match(/^\/api\/incidents\/(INC-[A-Za-z0-9-]+)\/resolve$/)
    if (req.method === 'POST' && incidentMatch) {
      const incident = incidentPage(store, { status: 'all', query: incidentMatch[1], page: 1, pageSize: 100 }, projectionRevision).items.find((item) => item.id === incidentMatch[1])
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
}

const tlsCertFile = process.env.THEMIS_MANAGEMENT_TLS_CERT_FILE || ''
const tlsKeyFile = process.env.THEMIS_MANAGEMENT_TLS_KEY_FILE || ''
const tlsCAFile = process.env.THEMIS_MANAGEMENT_TLS_CA_FILE || ''
const requireClientCertificate = process.env.THEMIS_MANAGEMENT_TLS_REQUIRE_CLIENT_CERT === '1'
if (Boolean(tlsCertFile) !== Boolean(tlsKeyFile)) throw new Error('both Management TLS certificate and key are required')
if (requireClientCertificate && !tlsCAFile) throw new Error('client-certificate authentication requires a Management TLS CA')
const server = tlsCertFile ? https.createServer({
  cert: readFileSync(tlsCertFile), key: readFileSync(tlsKeyFile), minVersion: 'TLSv1.2',
  ca: tlsCAFile ? readFileSync(tlsCAFile) : undefined,
  requestCert: Boolean(tlsCAFile), rejectUnauthorized: requireClientCertificate,
}, requestHandler) : http.createServer(requestHandler)

try {
  await load()
  semanticBroker = new SemanticAnalysisBroker({ store: cachedStore, persist, dataDir })
  await semanticBroker.start()
  reviewedPublisher = new ReviewedUrlPublisher({
    onPublished: async (store, snapshot) => {
      await reconcileURLLabelEvents(store, { refreshHosts: snapshot.entries.map((entry) => entry.host) })
    },
  })
  await reviewedPublisher.start(cachedStore, persist)
  if (process.env.THEMIS_URL_CLASSIFICATION_ENABLED === '1' && process.env.THEMIS_URL_CLASSIFICATION_FETCH_ENABLED === '1') {
    urlClassificationBroker = new URLClassificationBroker({
      store: cachedStore, persist,
      recheck: async (host) => lookupURLVerdict(cachedStore, { url: `https://${host}/` }),
      fetchEvidence: async (host) => fetchURLEvidence(host, process.env, fetch, getURLVerdictSettings(cachedStore).evidence_max_html_bytes),
      classify: async (input) => classifyURLEvidence(input),
      identifyProduct: process.env.THEMIS_URL_PRODUCT_IDENTITY_ENABLED === '1' ? async (input) => identifyURLProduct(input) : undefined,
      concurrency: Number(process.env.THEMIS_URL_CLASSIFICATION_WORKERS || 2),
      maxPending: Number(process.env.THEMIS_URL_CLASSIFICATION_MAX_PENDING || 1000),
    })
    await urlClassificationBroker.start()
    urlEvidenceStatus = await urlEvidenceHealth()
  }
  void reconcileURLLabelEvents(cachedStore)
} catch (error) {
  console.error(JSON.stringify({ event: 'management_startup_failed', code: error?.code || error?.name || 'startup_error' }))
  process.exit(1)
}

server.listen(port, host, () => console.log(`Themis Management listening on ${tlsCertFile ? 'https' : 'http'}://${host}:${port}`))
