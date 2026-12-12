import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Overview exposes separate Numbat DLP and entropy metrics', () => {
  assert.match(source('src/views.tsx'), /Numbat DLP findings/)
  assert.match(source('src/views.tsx'), /High entropy · Numbat/)
  assert.match(source('src/types.ts'), /numbat: \{ events: number/)
  assert.match(source('server/index.mjs'), /numbat: numbatMetrics\(recent\)/)
})
