import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const app = fs.readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')
const resolver = fs.readFileSync(new URL('../src/eventAvailability.ts', import.meta.url), 'utf8')
const drawer = app.slice(app.indexOf('function EventDetail'))

test('endpoint evidence drawer uses the shared availability resolver and endpoint inventory', () => {
  assert.match(app, /endpoint=\{data\?\.endpoints\.find/)
  assert.match(drawer, /eventDetailModel\(event, endpoint\)/)
  assert.match(drawer, /data-field-id=\{field.id\}/)
  assert.match(drawer, /data-state=\{field.state\}/)
  assert.match(drawer, /model.emptyFindings/)
})

test('generic export fallbacks are absent from the endpoint drawer implementation', () => {
  assert.doesNotMatch(drawer, /Not exported/)
  assert.doesNotMatch(resolver, /Not exported/)
})
