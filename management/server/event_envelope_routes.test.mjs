import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { appendFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const validV2 = () => JSON.parse(readFileSync(new URL('../../observability/examples/security-event-v2-metadata-only.example.json', import.meta.url), 'utf8'))

async function startManagement(dataDir, token) {
  const port = 22000 + Math.floor(Math.random() * 500)
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: token },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  const base = `http://127.0.0.1:${port}`
  for (let attempt = 0; attempt < 100; attempt++) {
    try { if ((await fetch(`${base}/api/health`)).ok) return { child, base, diagnostics: () => diagnostics } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  child.kill()
  throw new Error(`Management did not start: ${diagnostics}`)
}

async function request(base, token, method, route, input) {
  const response = await fetch(`${base}${route}`, { method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: input === undefined ? undefined : JSON.stringify(input) })
  return { status: response.status, body: await response.json() }
}

test('v2 ingestion preserves fields atomically and survives restart recovery', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-event-envelope-routes-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const token = 'event-envelope-test'
  let server = await startManagement(dataDir, token)
  t.after(async () => { server.child.kill(); await rm(dataDir, { recursive: true, force: true }) })

  const input = validV2()
  const accepted = await request(server.base, token, 'POST', '/api/events', input)
  assert.equal(accepted.status, 202)
  let bootstrap = await request(server.base, token, 'GET', '/api/bootstrap')
  assert.equal(bootstrap.status, 200)
  assert.equal(bootstrap.body.events.length, 1)
  assert.equal(bootstrap.body.events[0].producer.contract_version, 'security-event-v2')
  assert.equal(bootstrap.body.events[0].content_context.status, 'not_requested')
  assert.equal(bootstrap.body.events[0].field_meta['browser.family'].state, 'not_applicable')

  const duplicate = await request(server.base, token, 'POST', '/api/events', input)
  assert.equal(duplicate.status, 200)
  assert.equal(duplicate.body.duplicate, true)

  const beforeInvalid = await readFile(path.join(dataDir, 'store.json'), 'utf8')
  const invalid = validV2()
  invalid.content_context.status = 'inspected'
  invalid.redacted_text = 'invalid-private-content'
  const rejected = await request(server.base, token, 'POST', '/api/events', { ...invalid, event_id: 'evt-invalid-002' })
  assert.equal(rejected.status, 400)
  assert.equal(await readFile(path.join(dataDir, 'store.json'), 'utf8'), beforeInvalid)
  bootstrap = await request(server.base, token, 'GET', '/api/bootstrap')
  assert.equal(bootstrap.body.events.length, 1)

  server.child.kill()
  await new Promise((resolve) => setTimeout(resolve, 200))
  await appendFile(path.join(dataDir, 'events.jsonl'), '{"truncated"')
  server = await startManagement(dataDir, token)
  bootstrap = await request(server.base, token, 'GET', '/api/bootstrap')
  assert.equal(bootstrap.status, 200)
  assert.equal(bootstrap.body.events.length, 1)
  assert.equal(bootstrap.body.events[0].schema_version, 'themis.security_event.v2')
  assert.equal(bootstrap.body.events[0].field_meta['decision.findings'].state, 'not_inspected')
})
