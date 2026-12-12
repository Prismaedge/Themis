import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { canonicalPrompt, promptFingerprint, promptTransportDigest } from '../src/fingerprint.js'

test('prompt fingerprint matches the Go contract', async () => {
  const input = 'Themis\r\nCafe\u0301'
  const expected = 'bacd119922f10b6b7629fd3220387ff30716caef140d546e7f51c326aa52c2a4'
  assert.equal(canonicalPrompt(input), 'Themis\nCafé')
  assert.equal(await promptFingerprint(input), expected)
  assert.equal(await promptFingerprint('Themis\nCafé'), expected)
  assert.notEqual(await promptFingerprint('different'), expected)
})

test('prompt transport digest hashes raw UTF-8, not the canonical correlation fingerprint', async () => {
  const input = 'Themis\r\nCafe\u0301'
  const expected = createHash('sha256').update(Buffer.from(input, 'utf8')).digest('hex')
  assert.equal(await promptTransportDigest(input), expected)
  assert.notEqual(expected, await promptFingerprint(input))
})

test('Copilot trailing zero-width formatting does not change prompt identity', async () => {
  const visible = 'Evaluate this synthetic Copilot correlation fixture.'
  assert.equal(canonicalPrompt(`${visible}\u200b\u200c`), visible)
  assert.equal(await promptFingerprint(`${visible}\u200b\u200c`), await promptFingerprint(visible))
  assert.notEqual(await promptFingerprint('Themis\u200bHub'), await promptFingerprint('ThemisHub'))
})
