import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

test('fixture separates a blocked outcome from provider receipt', async (t) => {
  const port = 21000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(root, 'fixtures', 'fixture-server.mjs')], {
    env: { ...process.env, THEMIS_FIXTURE_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(() => child.kill())
  let ready = false
  for (let attempt = 0; attempt < 40; attempt += 1) {
    try { if ((await fetch(`${base}/health`)).ok) { ready = true; break } } catch { /* fixture is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready)
  await fetch(`${base}/__reset`, { method: 'POST' })
  const blocked = await fetch(`${base}/__result`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ provider: 'gemini', status: 'blocked', reason_code: 'sensitive_data', decision_action: 'block' }),
  })
  assert.equal(blocked.status, 202)
  let results = await (await fetch(`${base}/__results`)).json()
  assert.equal(results.observations[0].decision_action, 'block')
  assert.equal(results.receipts.length, 0)
  const receipt = await fetch(`${base}/__provider-receipt`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ provider: 'gemini', received_file: true, outcome: 'allowed', file_count: 1, content: 'must not be retained' }),
  })
  assert.equal(receipt.status, 202)
  results = await (await fetch(`${base}/__results`)).json()
  assert.deepEqual(results.receipts, [{ provider: 'gemini', received_file: true, outcome: 'allowed', file_count: 1 }])
})
