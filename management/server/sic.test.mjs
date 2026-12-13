import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import test from 'node:test'
import { authenticateSIC, canonicalSICRequest, enrollEndpoint, issueActivation, revokeEndpoint, sicSettings, updateSICSettings } from './sic.mjs'

function identity() {
  const pair = generateKeyPairSync('ed25519')
  return { privateKey: pair.privateKey, publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }) }
}

function fixture() {
  const store = {}
  const key = identity()
  const activation = issueActivation(store, { endpoint_id: 'WIN11-TEST' }, new Date('2026-12-13T00:00:00Z'))
  const enrolled = enrollEndpoint(store, { endpoint_id: 'WIN11-TEST', activation_token: activation.activation, public_key_pem: key.publicKey }, new Date('2026-12-13T00:00:10Z'))
  return { store, key, activation, enrolled }
}

function signedRequest(store, key, overrides = {}) {
  const value = {
    method: 'POST', target: '/api/endpoints/heartbeat', timestamp: String(Math.floor(Date.parse('2026-12-13T00:00:20Z') / 1000)), nonce: '1234567890abcdef1234',
    body: Buffer.from(JSON.stringify({ endpoint_id: 'WIN11-TEST' })), ...overrides,
  }
  const canonical = canonicalSICRequest(value)
  return {
    ...value,
    headers: {
      'x-themis-endpoint-id': 'WIN11-TEST', 'x-themis-timestamp': value.timestamp,
      'x-themis-nonce': value.nonce, 'x-themis-signature': sign(null, Buffer.from(canonical), key.privateKey).toString('base64'),
      ...overrides.headers,
    },
  }
}

test('one-time activation establishes endpoint trust and signed requests reject tampering and replay', () => {
  const now = Date.parse('2026-12-13T00:00:20Z')
  const { store, key, activation, enrolled } = fixture()
  assert.equal(enrolled.endpoint_id, 'WIN11-TEST')
  assert.equal(enrolled.key_fingerprint.length, 64)
  assert.throws(() => enrollEndpoint(store, { endpoint_id: 'WIN11-TEST', activation_token: activation.activation, public_key_pem: key.publicKey }, new Date('2026-12-13T00:00:21Z')), /invalid, expired, or already used/)

  const request = signedRequest(store, key)
  const accepted = authenticateSIC(store, request, now)
  assert.equal(accepted.ok, true)
  assert.equal(accepted.endpoint_id, 'WIN11-TEST')
  assert.equal(authenticateSIC(store, request, now).reason, 'SIC request replay detected')

  const other = fixture()
  const tampered = signedRequest(other.store, other.key, { nonce: 'abcdef1234567890abcdef' })
  tampered.body = Buffer.from('{"endpoint_id":"ATTACKER"}')
  assert.equal(authenticateSIC(other.store, tampered, now).reason, 'SIC signature verification failed')
})

test('SIC clock, revocation, rotation, and endpoint scope are enforced', () => {
  const now = Date.parse('2026-12-13T00:00:20Z')
  const { store, key } = fixture()
  assert.match(authenticateSIC(store, signedRequest(store, key), now + 301_000).reason, /clock skew/)
  assert.equal(revokeEndpoint(store, 'WIN11-TEST'), true)
  assert.equal(authenticateSIC(store, signedRequest(store, key), now).reason, 'endpoint trust is not established')

  const next = issueActivation(store, { endpoint_id: 'WIN11-TEST' }, new Date('2026-12-13T00:01:00Z'))
  const rotated = identity()
  enrollEndpoint(store, { endpoint_id: 'WIN11-TEST', activation_token: next.activation, public_key_pem: rotated.publicKey }, new Date('2026-12-13T00:01:10Z'))
  const accepted = authenticateSIC(store, signedRequest(store, rotated, { nonce: 'rotated-key-nonce-0001' }), Date.parse('2026-12-13T00:01:20Z'))
  assert.equal(accepted.ok, true)
})

test('SIC communication settings are bounded and retain safe defaults', () => {
  const store = {}
  assert.deepEqual(sicSettings(store), { heartbeat_interval_seconds: 60, event_flush_interval_seconds: 30, event_batch_size: 100 })
  assert.deepEqual(updateSICSettings(store, { heartbeat_interval_seconds: 120, event_flush_interval_seconds: 15, event_batch_size: 250 }), { heartbeat_interval_seconds: 120, event_flush_interval_seconds: 15, event_batch_size: 250 })
  assert.throws(() => updateSICSettings(store, { heartbeat_interval_seconds: 1 }), /between 15 and 3600/)
  assert.throws(() => updateSICSettings(store, { event_batch_size: 0 }), /between 1 and 1000/)
})
