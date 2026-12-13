import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify as verifySignature } from 'node:crypto'

const endpointPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
const noncePattern = /^[A-Za-z0-9_-]{16,80}$/
const signaturePattern = /^[A-Za-z0-9+/]{86,88}={0,2}$/
const maxClockSkewSeconds = 300
const replayRetentionMs = 10 * 60 * 1000

function safeText(value, maximum, label) {
  if (typeof value !== 'string' || !value.trim() || value.length > maximum || /[\x00\r\n]/.test(value)) throw new Error(`invalid ${label}`)
  return value.trim()
}

function integer(value, fallback, minimum, maximum, label) {
  if (value === undefined) return fallback
  if (!Number.isInteger(value) || value < minimum || value > maximum) throw new Error(`${label} must be between ${minimum} and ${maximum}`)
  return value
}

function digest(value) {
  return createHash('sha256').update(value).digest('hex')
}

function equalDigest(left, right) {
  const a = Buffer.from(String(left || ''), 'utf8')
  const b = Buffer.from(String(right || ''), 'utf8')
  return a.length === b.length && timingSafeEqual(a, b)
}

function publicKey(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 1024 || value.includes('\x00')) throw new Error('invalid public key')
  const pem = value.trim()
  let key
  try { key = createPublicKey(pem) } catch { throw new Error('invalid Ed25519 public key') }
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('endpoint key must be Ed25519')
  return { pem, fingerprint: digest(key.export({ type: 'spki', format: 'der' })) }
}

export function sicSettings(store) {
  return {
    heartbeat_interval_seconds: integer(store.sic_settings?.heartbeat_interval_seconds, 60, 15, 3600, 'heartbeat interval'),
    event_flush_interval_seconds: integer(store.sic_settings?.event_flush_interval_seconds, 30, 5, 300, 'event flush interval'),
    event_batch_size: integer(store.sic_settings?.event_batch_size, 100, 1, 1000, 'event batch size'),
  }
}

export function updateSICSettings(store, patch) {
  if (!patch || typeof patch !== 'object') throw new Error('invalid SIC settings')
  const current = sicSettings(store)
  store.sic_settings = {
    heartbeat_interval_seconds: integer(patch.heartbeat_interval_seconds, current.heartbeat_interval_seconds, 15, 3600, 'heartbeat interval'),
    event_flush_interval_seconds: integer(patch.event_flush_interval_seconds, current.event_flush_interval_seconds, 5, 300, 'event flush interval'),
    event_batch_size: integer(patch.event_batch_size, current.event_batch_size, 1, 1000, 'event batch size'),
  }
  return sicSettings(store)
}

export function issueActivation(store, input, now = new Date()) {
  const endpointID = safeText(input?.endpoint_id, 128, 'endpoint_id')
  if (!endpointPattern.test(endpointID)) throw new Error('invalid endpoint_id')
  const lifetime = integer(input?.expires_in_seconds, 900, 60, 3600, 'activation lifetime')
  const token = randomBytes(32).toString('base64url')
  const record = {
    id: randomBytes(12).toString('hex'), endpoint_id: endpointID, token_sha256: digest(token),
    created_at: now.toISOString(), expires_at: new Date(now.getTime() + lifetime * 1000).toISOString(), used_at: '',
  }
  store.sic_activations = [...(store.sic_activations || []), record].slice(-256)
  return { activation: token, endpoint_id: endpointID, expires_at: record.expires_at, id: record.id }
}

export function enrollEndpoint(store, input, now = new Date()) {
  const endpointID = safeText(input?.endpoint_id, 128, 'endpoint_id')
  if (!endpointPattern.test(endpointID)) throw new Error('invalid endpoint_id')
  const activation = safeText(input?.activation_token, 128, 'activation token')
  const identity = publicKey(input?.public_key_pem)
  const activationHash = digest(activation)
  const record = (store.sic_activations || []).find((candidate) => candidate.endpoint_id === endpointID && !candidate.used_at && equalDigest(candidate.token_sha256, activationHash))
  if (!record || Date.parse(record.expires_at) < now.getTime()) throw new Error('activation token is invalid, expired, or already used')
  record.used_at = now.toISOString()
  const existing = (store.sic_endpoints || []).find((candidate) => candidate.endpoint_id === endpointID)
  const endpoint = {
    endpoint_id: endpointID, public_key_pem: identity.pem, key_fingerprint: identity.fingerprint,
    enrolled_at: existing?.enrolled_at || now.toISOString(), rotated_at: existing ? now.toISOString() : '', status: 'active',
  }
  store.sic_endpoints = [...(store.sic_endpoints || []).filter((candidate) => candidate.endpoint_id !== endpointID), endpoint]
  store.sic_replay = (store.sic_replay || []).filter((entry) => entry.endpoint_id !== endpointID)
  return { endpoint_id: endpointID, key_fingerprint: identity.fingerprint, server_time: now.toISOString(), settings: sicSettings(store) }
}

export function canonicalSICRequest({ method, target, timestamp, nonce, body = Buffer.alloc(0) }) {
  return ['THEMIS-SIC-v1', String(method).toUpperCase(), target, timestamp, nonce, digest(body)].join('\n')
}

export function authenticateSIC(store, request, now = Date.now()) {
  const headers = request.headers || {}
  const endpointID = String(headers['x-themis-endpoint-id'] || '')
  const timestamp = String(headers['x-themis-timestamp'] || '')
  const nonce = String(headers['x-themis-nonce'] || '')
  const signature = String(headers['x-themis-signature'] || '')
  if (!endpointPattern.test(endpointID) || !/^\d{10}$/.test(timestamp) || !noncePattern.test(nonce) || !signaturePattern.test(signature)) return { ok: false, reason: 'invalid SIC headers' }
  if (Math.abs(now / 1000 - Number(timestamp)) > maxClockSkewSeconds) return { ok: false, reason: 'SIC clock skew exceeded' }
  const endpoint = (store.sic_endpoints || []).find((candidate) => candidate.endpoint_id === endpointID && candidate.status === 'active')
  if (!endpoint) return { ok: false, reason: 'endpoint trust is not established' }
  const replayKey = `${endpointID}:${nonce}`
  const replay = (store.sic_replay || []).some((entry) => `${entry.endpoint_id}:${entry.nonce}` === replayKey)
  if (replay) return { ok: false, reason: 'SIC request replay detected' }
  const canonical = canonicalSICRequest({ method: request.method, target: request.target, timestamp, nonce, body: request.body })
  let valid = false
  try { valid = verifySignature(null, Buffer.from(canonical), endpoint.public_key_pem, Buffer.from(signature, 'base64')) } catch { valid = false }
  if (!valid) return { ok: false, reason: 'SIC signature verification failed' }
  store.sic_replay = [...(store.sic_replay || []).filter((entry) => now - Date.parse(entry.seen_at) <= replayRetentionMs), { endpoint_id: endpointID, nonce, seen_at: new Date(now).toISOString() }].slice(-4096)
  return { ok: true, endpoint_id: endpointID, key_fingerprint: endpoint.key_fingerprint }
}

export function revokeEndpoint(store, endpointID) {
  const endpoint = (store.sic_endpoints || []).find((candidate) => candidate.endpoint_id === endpointID)
  if (!endpoint) return false
  endpoint.status = 'revoked'
  endpoint.revoked_at = new Date().toISOString()
  return true
}
