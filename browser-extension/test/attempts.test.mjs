import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { chunksFor, startAttempt, appendAttemptChunk, completeAttempt, abortAttempt, markChunkAcknowledged, base64Encode, base64Decode } from '../src/attempts.js'
import { createSha256 } from '../src/hashing.js'

test('chunks preserve bytes and streaming SHA-256 matches Node', () => {
  const input = new Uint8Array(256 * 1024 + 7).fill(65)
  const chunks = [...chunksFor(input)]
  assert.equal(chunks.length, 2)
  assert.equal(chunks[0].length, 256 * 1024)
  assert.equal(chunks[1].length, 7)
  const streaming = createSha256()
  for (const chunk of chunks) streaming.update(chunk)
  const expected = createHash('sha256').update(input).digest('hex')
  assert.equal(streaming.digestHex(), expected)
})

test('attempt messages preserve ordering and completion metadata', () => {
  const attempt = {
    attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(), provider: 'gemini',
    action: 'submit', artifact_kind: 'attachment', extension_version: '0.1.0',
    media_type: 'text/plain', declared_size: 4, next_sequence: 0,
    content_sha256: '532eaabd9574880dbf76b9b8cc00832c20a6ec113d682299550d7a6e0f345e25',
  }
  assert.equal(startAttempt(attempt).type, 'start')
  const chunk = appendAttemptChunk(attempt, 'VGVzdA==')
  assert.equal(chunk.type, 'chunk')
  assert.equal(chunk.sequence, 0)
  assert.throws(() => appendAttemptChunk(attempt, 'VGVzdA=='), /sequence/)
  markChunkAcknowledged(attempt)
  assert.equal(attempt.next_sequence, 1)
  assert.equal(appendAttemptChunk(attempt, 'VGVzdA==').sequence, 1)
  assert.equal(completeAttempt(attempt).content_sha256, attempt.content_sha256)
  assert.equal(abortAttempt(attempt).type, 'abort')
})

test('Base64 round trip preserves UTF-8 and arbitrary bytes', () => {
  for (const text of ['Synthetic benchmark prompt', 'customer_id,email,hkid\n1,synthetic@example.invalid,AB1234567\n', 'Themis Café 港股']) {
    const bytes = new TextEncoder().encode(text)
    assert.deepEqual(base64Decode(base64Encode(bytes)), bytes)
  }
  const binary = Uint8Array.from({ length: 4096 }, (_, index) => index % 256)
  assert.deepEqual(base64Decode(base64Encode(binary)), binary)
})
