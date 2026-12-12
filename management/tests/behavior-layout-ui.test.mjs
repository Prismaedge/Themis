import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const behavior = fs.readFileSync(new URL('../src/Behavior.tsx', import.meta.url), 'utf8')

test('Behavior uses conditional full-width layout and resets scroll when the rail closes', () => {
  assert.match(behavior, /behaviorLayoutClass/)
  assert.match(behavior, /scrollTo\(\{ left: 0/)
})
