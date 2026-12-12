import test from 'node:test'
import assert from 'node:assert/strict'
import { behaviorLayoutClass } from './behaviorVisibility.ts'

test('closing highlighted sessions releases the rail column for a full-width Sankey', () => {
  assert.equal(behaviorLayoutClass(false), 'min-w-0')
  assert.match(behaviorLayoutClass(true), /360px/)
  assert.doesNotMatch(behaviorLayoutClass(false), /360px/)
})
