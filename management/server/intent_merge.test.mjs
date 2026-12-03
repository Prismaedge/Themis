import test from 'node:test'
import assert from 'node:assert/strict'
import { shouldReplaceIntent } from './intent_merge.mjs'

test('intent updates are timestamp ordered and preserve declared purpose', () => {
  const declared = { label: 'Declared task', origin: 'declared' }
  assert.equal(shouldReplaceIntent(declared, { label: 'Model guess', origin: 'inferred', evaluated_at: '2026-11-30T00:00:00Z' }), false)
  assert.equal(shouldReplaceIntent(undefined, { label: 'Initial inference', origin: 'inferred' }), true)
  const older = { label: 'Older inference', origin: 'inferred', evaluated_at: '2026-11-30T00:00:00Z' }
  const newer = { label: 'Newer inference', origin: 'inferred', evaluated_at: '2026-11-30T00:01:00Z' }
  assert.equal(shouldReplaceIntent(older, newer), true)
  assert.equal(shouldReplaceIntent(newer, older), false)
  assert.equal(shouldReplaceIntent(older, declared), true)
  assert.equal(shouldReplaceIntent(older, { label: '', origin: 'inferred' }), false)
})
