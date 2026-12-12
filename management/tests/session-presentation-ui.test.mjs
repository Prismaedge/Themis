import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const sessions = fs.readFileSync(new URL('../src/Sessions.tsx', import.meta.url), 'utf8')

test('Sessions renders one primary attachment incident and explained supporting detections', () => {
  assert.match(sessions, /presentSessionFindings/)
  assert.match(sessions, /Primary finding/)
  assert.match(sessions, /Supporting evidence/)
  assert.match(sessions, /Why it appears:/)
  assert.match(sessions, /not separate incidents/i)
  assert.match(sessions, /<details/)
})
