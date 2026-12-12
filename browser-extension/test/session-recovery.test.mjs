import test from 'node:test'
import assert from 'node:assert/strict'
import { discardStaleAttempts } from '../src/session-recovery.js'

test('worker recovery clears only stale browser attempt metadata', async () => {
  const items = { 'browserAttempt:one': { attempt_id: 'one' }, unrelated: { retained: true } }
  const storage = {
    async get() { return { ...items } },
    async remove(keys) { for (const key of keys) delete items[key] },
  }
  assert.equal(await discardStaleAttempts(storage), 1)
  assert.deepEqual(items, { unrelated: { retained: true } })
})
