import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('Management recovers valid event history after a torn final record', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-recovery-'))
  const port = 19000 + Math.floor(Math.random() * 1000)
  const event = { event_id: 'evt-valid', endpoint_id: 'WIN11-TEST', occurred_at: '2026-11-25T01:00:00Z', decision: { verdict: 'allow', session_id: 'session-1', attribution: { provider: 'Microsoft Copilot' }, findings: [] } }
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  await writeFile(path.join(dataDir, 'events.jsonl'), `${JSON.stringify(event)}\n{"event_id":"torn`)
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], { env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'recovery-test' }, stdio: ['ignore', 'pipe', 'pipe'] })
  let errors = ''
  child.stderr.on('data', (chunk) => { errors = `${errors}${chunk}`.slice(-2000) })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let healthy = false
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try { if ((await fetch(`http://127.0.0.1:${port}/api/health`)).ok) { healthy = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(healthy, `Management did not start: ${errors}`)
  const response = await fetch(`http://127.0.0.1:${port}/api/bootstrap`, { headers: { Authorization: 'Bearer recovery-test' } })
  assert.equal(response.status, 200)
  const bootstrap = await response.json()
  assert.equal(bootstrap.events.filter((item) => item.event_id === 'evt-valid').length, 1)
  assert.ok(!errors.includes('torn'), 'raw corrupt record must not be logged')
})
