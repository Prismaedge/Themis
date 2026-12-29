import { promptTransportDigest } from './fingerprint.js'
import { startAttempt, appendAttemptChunk, completeAttempt, abortAttempt, markChunkAcknowledged, chunksFor, base64Encode, base64Decode } from './attempts.js'
import { createSha256 } from './hashing.js'
import { createNativeClient } from './native-client.js'
import { discardStaleAttempts } from './session-recovery.js'
import { normalizeFileOutcome, policyFromDecision } from './outcome-policy.js'
import { truncateUtf8, utf8ByteLength } from './utf8.js'
import { createNavigationController } from './navigation.js'
import { createDownloadController } from './downloads.js'

const native = createNativeClient()
const navigationAuditNative = createNativeClient()
const attempts = new Map()
const pendingWarnings = new Map()
const promptGates = new Map()
const recentPrompts = new Map()
const promptGateTTL = 30000
const maxPendingWarnings = 256
const extensionVersion = chrome.runtime.getManifest().version
const navigation = createNavigationController(native, chrome, extensionVersion, undefined, navigationAuditNative)
const downloads = createDownloadController(navigation, chrome)
let queue = Promise.resolve()
let cachedBrowserPolicy = { action: 'observe', failure_mode: 'fail_open' }
const browserPolicyReady = chrome.storage.local.get('browserPolicy').then((value) => {
  const policy = value.browserPolicy
  if (['block', 'observe', 'redact', 'warn', 'off'].includes(policy?.action) && ['fail_open', 'fail_closed'].includes(policy?.failure_mode)) cachedBrowserPolicy = policy
}).catch(() => undefined)

function enqueue(operation) {
  const result = queue.then(operation, operation)
  queue = result.catch(() => undefined)
  return result
}

async function normalizeFileResponse(provider, response) {
  await browserPolicyReady
  notePromptGate(provider, response)
  const policy = policyFromDecision(response?.decision)
  if (policy) {
    cachedBrowserPolicy = policy
    try { await chrome.storage.local.set({ browserPolicy: policy }) } catch { /* policy persistence is best-effort; memory remains authoritative */ }
  }
  return normalizeFileOutcome(response, cachedBrowserPolicy)
}

function newAttempt({ provider, action, artifactKind, mediaType, declaredSize, fileExtension }) {
  return {
    attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(), provider, action,
    artifact_kind: artifactKind, extension_version: extensionVersion, extension_id: chrome.runtime.id,
    media_type: mediaType || 'application/octet-stream', declared_size: declaredSize,
    file_extension: fileExtension, next_sequence: 0,
  }
}

async function remember(attempt) {
  const { attempt_id, artifact_id, provider, action, artifact_kind, extension_version, extension_id, media_type, declared_size, file_extension, next_sequence } = attempt
  await chrome.storage.session.set({ [`browserAttempt:${attempt_id}`]: { attempt_id, artifact_id, provider, action, artifact_kind, extension_version, extension_id, media_type, declared_size, file_extension, next_sequence } })
}

async function releaseAttempt(attemptID) {
  attempts.delete(attemptID)
  await chrome.storage.session.remove(`browserAttempt:${attemptID}`)
}

function notePromptGate(provider, response) {
  const gate = response?.prompt_gate
  if (!provider || !gate || typeof gate.hold !== 'boolean') return
  const disabled = gate.disabled === true
  const semantic = gate.semantic_analysis
  const semanticAnalysis = semantic && typeof semantic.enabled === 'boolean'
    ? { enabled: !disabled && semantic.enabled, content_mode: 'redacted', max_text_bytes: Number.isInteger(semantic.max_text_bytes) ? Math.max(1024, Math.min(262144, semantic.max_text_bytes)) : 262144 }
    : { enabled: false, content_mode: 'redacted', max_text_bytes: 262144 }
  promptGates.set(provider, { hold: disabled ? false : gate.hold, fail_closed: disabled ? false : gate.fail_closed === true, disabled, semantic_analysis: semanticAnalysis, at: Date.now() })
}

// The gate hint travels on native responses; a config query refreshes it on
// demand so the first submission after a policy change is also held.
async function queryPromptGate({ provider }) {
  const cached = promptGates.get(provider)
  if (cached && Date.now() - cached.at < promptGateTTL) return { hold: cached.hold, fail_closed: cached.fail_closed, disabled: cached.disabled === true, semantic_analysis: cached.semantic_analysis }
  try {
    const response = await native.post({
      schema_version: 1, type: 'config', attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(),
      provider, action: 'submit', artifact_kind: 'prompt', extension_version: extensionVersion, extension_id: chrome.runtime.id,
      media_type: 'text/plain', declared_size: 0,
    })
    notePromptGate(provider, response)
  } catch { /* keep the last known gate projection */ }
  const fresh = promptGates.get(provider)
  return fresh ? { hold: fresh.hold, fail_closed: fresh.fail_closed, disabled: fresh.disabled === true, semantic_analysis: fresh.semantic_analysis } : { hold: false, fail_closed: false, disabled: false, semantic_analysis: { enabled: false, content_mode: 'redacted', max_text_bytes: 262144 } }
}

function rememberPrompt(provider, text) {
  const normalized = String(text || '').trim()
  if (!normalized) return
  const previous = recentPrompts.get(provider)
  if (previous && previous.text === normalized && Date.now() - previous.at < 5000) return
  recentPrompts.set(provider, { text: normalized, at: Date.now() })
}

function takePrompt(provider) {
  const prompt = recentPrompts.get(provider)
  recentPrompts.delete(provider)
  if (!prompt || Date.now() - prompt.at > 300000) return ''
  return prompt.text
}

async function sendPrompt({ provider, action, text }) {
  const gate = await queryPromptGate({ provider })
  if (gate.disabled) return { status: 'observed', reason_code: 'inspection_disabled' }
  const bytes = new TextEncoder().encode(String(text || ''))
  const attempt = newAttempt({ provider, action, artifactKind: 'prompt', mediaType: 'text/plain', declaredSize: bytes.length })
  attempts.set(attempt.attempt_id, attempt)
  await remember(attempt)
  try {
    let response = await native.post(startAttempt(attempt))
    notePromptGate(provider, response)
    if (response.status !== 'observed' || response.reason_code === 'inspection_disabled') {
      await releaseAttempt(attempt.attempt_id)
      return response
    }
    for (const chunk of chunksFor(bytes)) {
      response = await native.post(appendAttemptChunk(attempt, base64Encode(chunk)))
      notePromptGate(provider, response)
      if (response.status !== 'observed' || response.reason_code === 'inspection_disabled') {
        await releaseAttempt(attempt.attempt_id)
        return response
      }
      markChunkAcknowledged(attempt)
      await remember(attempt)
    }
    attempt.content_sha256 = await promptTransportDigest(String(text || ''))
    response = await native.post(completeAttempt(attempt))
    notePromptGate(provider, response)
    if (attempt.action === 'submit' && response.status === 'observed' && !['block', 'warn'].includes(response?.decision?.action) && gate.semantic_analysis?.enabled) rememberPrompt(provider, text)
    if (response?.decision?.action === 'warn') rememberWarning(attempt, response.decision)
    await releaseAttempt(attempt.attempt_id)
    return response
  } catch {
    await releaseAttempt(attempt.attempt_id)
    return { status: 'unavailable', reason_code: 'agent_unavailable' }
  }
}

async function sendSemanticTurn({ provider, conversation_id, turn_id, complete, collected_at, text }) {
  const gate = await queryPromptGate({ provider })
  if (gate.disabled || !gate.semantic_analysis?.enabled) return { status: 'unavailable', reason_code: 'semantic_disabled' }
  const outbound = takePrompt(provider)
  const maximum = gate.semantic_analysis.max_text_bytes
  const inbound = truncateUtf8(text, Math.max(0, maximum - utf8ByteLength(outbound) - (outbound ? 1 : 0)))
  const combined = outbound + (outbound && inbound ? '\n' : '') + inbound
  if (!combined || utf8ByteLength(combined) > maximum) return { status: 'incomplete', reason_code: 'over_budget' }
  const response = await native.post({
    schema_version: 1, type: 'semantic_turn', attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(),
    provider, action: 'submit', artifact_kind: 'prompt', extension_version: extensionVersion, extension_id: chrome.runtime.id,
    media_type: 'text/plain', declared_size: utf8ByteLength(combined),
    semantic_turn: {
      conversation: { conversation_id, turn_id, complete: complete === true, collected_at },
      content: {
        mode: 'redacted', text: combined, outbound_text: outbound, inbound_text: inbound, language: 'en',
        text_sha256: createSha256().update(new TextEncoder().encode(combined)).digestHex(), raw_content_approved: false, retention_seconds: 3600,
        redaction: { status: 'not_applied', scan_completed: false, categories: [] }, attachments: [],
      },
    },
  })
  notePromptGate(provider, response)
  return response
}

async function startFile({ provider, action, mediaType, size, fileExtension }) {
  const gate = await queryPromptGate({ provider })
  if (gate.disabled) return { status: 'observed', reason_code: 'inspection_disabled' }
  const attempt = newAttempt({ provider, action, artifactKind: 'attachment', mediaType, declaredSize: size, fileExtension })
  attempt.hash = createSha256()
  attempts.set(attempt.attempt_id, attempt)
  await remember(attempt)
  try {
    const response = await normalizeFileResponse(attempt.provider, await native.post(startAttempt(attempt)))
    if (response.status !== 'observed' || response.reason_code === 'inspection_disabled') await releaseAttempt(attempt.attempt_id)
    return { ...response, attempt_id: attempt.attempt_id, artifact_id: attempt.artifact_id }
  } catch {
    await releaseAttempt(attempt.attempt_id)
    return normalizeFileResponse({ status: 'unavailable', reason_code: 'agent_unavailable', attempt_id: attempt.attempt_id, artifact_id: attempt.artifact_id })
  }
}

async function chunkFile({ attempt_id: attemptID, content_base64: contentBase64 }) {
  const attempt = attempts.get(attemptID)
  if (!attempt) return normalizeFileResponse({ status: 'incomplete', reason_code: 'invalid_stream' })
  const gate = await queryPromptGate({ provider: attempt.provider })
  if (gate.disabled) {
    await releaseAttempt(attemptID)
    return { status: 'observed', reason_code: 'inspection_disabled' }
  }
  try {
    const response = await normalizeFileResponse(attempt.provider, await native.post(appendAttemptChunk(attempt, contentBase64)))
    if (response.status !== 'observed' || response.reason_code === 'inspection_disabled') {
      await releaseAttempt(attemptID)
      return response
    }
    attempt.hash.update(base64Decode(contentBase64))
    markChunkAcknowledged(attempt)
    await remember(attempt)
    return response
  } catch {
    await releaseAttempt(attemptID)
    return normalizeFileResponse({ status: 'unavailable', reason_code: 'agent_unavailable' })
  }
}

async function completeFile({ attempt_id: attemptID, inspection_text_base64: inspectionTextBase64 }) {
  const attempt = attempts.get(attemptID)
  if (!attempt) return normalizeFileResponse({ status: 'incomplete', reason_code: 'invalid_stream' })
  const gate = await queryPromptGate({ provider: attempt.provider })
  if (gate.disabled) {
    await releaseAttempt(attemptID)
    return { status: 'observed', reason_code: 'inspection_disabled' }
  }
  try {
    if (inspectionTextBase64) {
      const text = base64Decode(inspectionTextBase64)
      if (!text.length || text.length > 512 * 1024) {
        await releaseAttempt(attemptID)
        return normalizeFileResponse({ status: 'incomplete', reason_code: 'over_budget' })
      }
      attempt.inspection_text_base64 = inspectionTextBase64
      attempt.inspection_text_sha256 = createSha256().update(text).digestHex()
    }
    attempt.content_sha256 = attempt.hash.digestHex()
    const response = await normalizeFileResponse(attempt.provider, await native.post(completeAttempt(attempt)))
    if (response?.decision?.action === 'warn') rememberWarning(attempt, response.decision)
    else {
      pendingWarnings.delete(attemptID)
      void chrome.storage.session.remove(`browserWarning:${attemptID}`).catch(() => undefined)
    }
    await releaseAttempt(attemptID)
    return response
  } catch {
    await releaseAttempt(attemptID)
    return normalizeFileResponse({ status: 'unavailable', reason_code: 'agent_unavailable' })
  }
}

function rememberWarning(attempt, decision) {
  const now = Date.now()
  for (const [id, warning] of pendingWarnings) {
    if (warning.expires_at <= now) pendingWarnings.delete(id)
  }
  while (pendingWarnings.size >= maxPendingWarnings) {
    const oldest = pendingWarnings.keys().next().value
    pendingWarnings.delete(oldest)
    void chrome.storage.session.remove(`browserWarning:${oldest}`).catch(() => undefined)
  }
  const record = {
    attempt_id: attempt.attempt_id, artifact_id: attempt.artifact_id, provider: attempt.provider,
    action: attempt.action, artifact_kind: attempt.artifact_kind, media_type: attempt.media_type,
    declared_size: attempt.declared_size, override_allowed: decision.override_allowed === true,
    override_reason_required: decision.override_reason_required === true,
    expires_at: Date.parse(decision.expires_at || '') || now + 30000,
  }
  pendingWarnings.set(attempt.attempt_id, record)
  // The MV3 service worker can be suspended between the warn decision and the
  // user's override. Session storage preserves the pending warning across a
  // worker restart; it never carries content, only metadata and fingerprints.
  void chrome.storage.session.set({ [`browserWarning:${attempt.attempt_id}`]: record }).catch(() => undefined)
}

async function overrideWarning({ attempt_id: attemptID, justification }) {
  let warning = pendingWarnings.get(attemptID)
  if (!warning) {
    try {
      const stored = await chrome.storage.session.get(`browserWarning:${attemptID}`)
      warning = stored[`browserWarning:${attemptID}`]
    } catch { warning = undefined }
  }
  pendingWarnings.delete(attemptID)
  void chrome.storage.session.remove(`browserWarning:${attemptID}`).catch(() => undefined)
  if (!warning || warning.expires_at <= Date.now()) {
    return { status: 'incomplete', reason_code: 'override_unavailable' }
  }
  const text = String(justification || '').slice(0, 1000)
  try {
    const response = await native.post({
      schema_version: 1, type: 'override', attempt_id: warning.attempt_id, artifact_id: warning.artifact_id,
      provider: warning.provider, action: warning.action, artifact_kind: warning.artifact_kind,
      extension_version: extensionVersion, extension_id: chrome.runtime.id, media_type: warning.media_type, declared_size: warning.declared_size,
      justification: text,
    })
    notePromptGate(warning.provider, response)
    await navigation.authorizeOverride({ attempt_id: attemptID, artifact_id: warning.artifact_id }, response)
    downloads.authorizeOverride({ attempt_id: attemptID }, response)
    return response
  } catch {
    return { status: 'unavailable', reason_code: 'agent_unavailable' }
  }
}

async function abort({ attempt_id: attemptID }) {
  const attempt = attempts.get(attemptID)
  if (attempt) {
    try {
      const response = await normalizeFileResponse(attempt.provider, await native.post(abortAttempt(attempt)))
      await releaseAttempt(attemptID)
      return response
    } catch {
      await releaseAttempt(attemptID)
      return normalizeFileResponse({ status: 'unavailable', reason_code: 'agent_unavailable' })
    }
  }
  return normalizeFileResponse({ status: 'incomplete', reason_code: 'cancelled' })
}

async function evaluateNavigation(message, sender) {
  const response = await navigation.evaluate(message, sender)
  if (response?.decision?.action === 'warn') {
    rememberWarning({
      attempt_id: response.attempt_id, artifact_id: response.artifact_id, provider: 'browser', action: 'connect',
      artifact_kind: 'navigation', media_type: '', declared_size: 0,
    }, response.decision)
  }
  return response
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const operations = {
    'themis.prompt': () => sendPrompt(message),
    'themis.semantic.turn': () => sendSemanticTurn(message),
    'themis.navigation.current': () => navigation.current(message, sender),
    'themis.navigation.evaluate': () => evaluateNavigation(message, sender),
    'themis.navigation.permit': () => navigation.permit(message, sender),
    'themis.navigation.configure': () => navigation.configure(),
    'themis.secure.config': () => navigation.settings(),
    'themis.download.pending': () => downloads.pending(message),
    'themis.download.resume': () => downloads.resume(message),
    'themis.download.cancel': () => downloads.cancel(message),
    'themis.prompt.gate': () => queryPromptGate(message),
    'themis.file.start': () => startFile(message),
    'themis.file.chunk': () => chunkFile(message),
    'themis.file.complete': () => completeFile(message),
    'themis.override': () => overrideWarning(message),
    'themis.abort': () => abort(message),
  }
  const operation = operations[message?.type]
  if (!operation) {
    sendResponse({ status: 'incomplete', reason_code: 'unsupported' })
    return false
  }
  enqueue(operation).then(sendResponse)
  return true
})

function recoverStaleAttempts() {
  attempts.clear()
  pendingWarnings.clear()
  promptGates.clear()
  recentPrompts.clear()
  void discardStaleAttempts(chrome.storage.session)
  // browserWarning records are intentionally retained across worker restarts;
  // their 30-second expiry is enforced when an override is attempted.
}

recoverStaleAttempts()
void enqueue(() => navigation.configure()).catch(() => undefined)
chrome.runtime.onStartup.addListener(() => {
  recoverStaleAttempts()
  void enqueue(() => navigation.configure()).catch(() => undefined)
})
if (chrome.alarms?.create) {
  chrome.alarms.create('themis-signed-policy-refresh', { periodInMinutes: 0.5 })
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === 'themis-signed-policy-refresh') void enqueue(() => navigation.configure()).catch(() => undefined)
  })
}
