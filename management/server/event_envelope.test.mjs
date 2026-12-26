import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { normalizeSecurityEvent } from './event_envelope.mjs'

const validV2 = () => JSON.parse(readFileSync(new URL('../../observability/examples/security-event-v2-metadata-only.example.json', import.meta.url), 'utf8'))
const legacy = () => ({ event_id: 'evt-legacy-001', endpoint_id: 'WIN11-A17', occurred_at: '2026-12-26T00:00:00Z', decision: { verdict: 'allow', attribution: { provider: 'Gemini' } } })

test('legacy and explicit v1 records remain compatible', () => {
  const unversioned = legacy()
  assert.equal(normalizeSecurityEvent(unversioned).sourceVersion, 'legacy')
  assert.equal(normalizeSecurityEvent(unversioned).event, unversioned)
  const v1 = { ...legacy(), schema_version: 'themis.security_event.v1' }
  assert.equal(normalizeSecurityEvent(v1).sourceVersion, 'v1')
  assert.equal(normalizeSecurityEvent(v1).event, v1)
})

test('valid v2 records preserve every field group without mutating input', () => {
  const input = validV2()
  const before = JSON.stringify(input)
  const result = normalizeSecurityEvent(input)
  assert.equal(result.sourceVersion, 'v2')
  assert.equal(result.event, input)
  assert.equal(result.event.producer.version, '0.1.28')
  assert.equal(result.event.content_context.status, 'not_requested')
  assert.equal(JSON.stringify(input), before)
})

test('unsupported versions and invalid v2 records fail with content-safe errors', () => {
  assert.throws(() => normalizeSecurityEvent({ ...legacy(), schema_version: 'themis.security_event.v99' }), /invalid security event envelope/)
  const invalid = validV2()
  invalid.content_context.status = 'inspected'
  invalid.redacted_text = 'private-evidence-that-must-not-enter-errors'
  assert.throws(
    () => normalizeSecurityEvent(invalid),
    (error) => error.message === 'invalid security event envelope' && !error.message.includes(invalid.redacted_text),
  )
})
