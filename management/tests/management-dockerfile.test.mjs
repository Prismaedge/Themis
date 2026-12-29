import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const dockerfile = fs.readFileSync(new URL('../../deploy/management.Dockerfile', import.meta.url), 'utf8')
const envelope = fs.readFileSync(new URL('../server/event_envelope.mjs', import.meta.url), 'utf8')

test('Management image contains every observability schema loaded at startup', () => {
  for (const version of ['v1', 'v2']) {
    assert.match(envelope, new RegExp(`observability/${version}/security-event\\.schema\\.json`))
    assert.ok(
      dockerfile.includes(`schemas/observability/${version} /schemas/observability/${version}`),
      `Management image must copy observability ${version}`,
    )
  }
})
