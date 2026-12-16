import test from 'node:test'
import assert from 'node:assert/strict'
import { truncateUtf8, utf8ByteLength } from '../src/utf8.js'

test('UTF-8 truncation preserves byte limits and valid Unicode', () => {
  assert.equal(truncateUtf8('abcdef', 4), 'abcd')
  assert.equal(truncateUtf8('A😀B', 4), 'A')
  assert.equal(truncateUtf8('A😀B', 5), 'A😀')
  assert.equal(truncateUtf8('A😀B', 6), 'A😀B')
  const truncated = truncateUtf8('安全審査と分析', 9)
  assert.ok(utf8ByteLength(truncated) <= 9)
  assert.doesNotThrow(() => new TextDecoder('utf-8', { fatal: true }).decode(new TextEncoder().encode(truncated)))
})
