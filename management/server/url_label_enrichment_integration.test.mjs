import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

async function deferredProvider() {
  let release
  const gate = new Promise((resolve) => { release = resolve })
  const state = { started: false, completed: false, calls: 0 }
  const server = http.createServer(async (request, response) => {
    if (request.method !== 'POST' || request.url !== '/v1/verdict') {
      response.writeHead(404).end(); return
    }
    state.started = true
    state.calls += 1
    await gate
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({
      provider: 'test-provider', provider_version: 'v1', categories: ['business'], confidence: 0.8,
      observed_at: new Date().toISOString(), expires_at: new Date(Date.now() + 60000).toISOString(),
    }))
    state.completed = true
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return {
    url: `http://127.0.0.1:${server.address().port}`, state,
    release: () => release(),
    close: () => new Promise((resolve) => server.close(resolve)),
  }
}

async function startManagement(dataDir, token, providerURL) {
  const port = 23000 + Math.floor(Math.random() * 500)
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: {
      ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_DATABASE_URL: '', THEMIS_MANAGEMENT_PORT: String(port),
      THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: token,
      THEMIS_URL_VERDICT_TOKEN: '0123456789abcdef', THEMIS_URL_LABEL_ENRICHMENT_ENABLED: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  const base = `http://127.0.0.1:${port}`
  for (let attempt = 0; attempt < 100; attempt++) {
    try { if ((await fetch(`${base}/api/health`)).ok) return { child, base, diagnostics: () => diagnostics } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  child.kill()
  throw new Error(`Management did not start for ${providerURL}: ${diagnostics}`)
}

async function request(base, token, method, route, input) {
  const response = await fetch(`${base}${route}`, {
    method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: input === undefined ? undefined : JSON.stringify(input),
  })
  return { status: response.status, body: await response.json() }
}

function mediatedEvent() {
  const at = new Date().toISOString()
  return {
    event_id: 'evt-async-label', endpoint_id: 'WIN11-TEST', occurred_at: at,
    decision: {
      id: 'flow-async-label', session_id: 'session-async-label', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: at,
      host: 'public.example', attribution: { provider: 'Gemini', channel: 'web_or_api', evidence: 'destination', confidence: 0.8, shadow_ai: false },
      findings: [], coverage: { mediated: true, content_inspected: false },
    },
  }
}

test('ingestion returns before deferred enrichment and bootstrap later exposes the same event', async (t) => {
  const provider = await deferredProvider()
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-url-label-routes-'))
  const token = 'url-label-routes-test'
  let server
  t.after(async () => {
    if (server) server.child.kill()
    await provider.close()
    await rm(dataDir, { recursive: true, force: true })
  })
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [], policies: [], endpoints: [],
    url_verdict_settings: { relay_enabled: true, provider_url: provider.url, cache_days: 30, allow_stale: false },
  }))
  server = await startManagement(dataDir, token, provider.url)
  const input = mediatedEvent()
  const originalDecision = JSON.stringify(input.decision)
  const accepted = await request(server.base, token, 'POST', '/api/events', input)
  assert.equal(accepted.status, 202, JSON.stringify(accepted.body))
  assert.equal(provider.state.completed, false)
  let bootstrap = await request(server.base, token, 'GET', '/api/bootstrap')
  assert.equal(bootstrap.body.events[0].url_label.status, 'pending')
  provider.release()
  let completed
  for (let attempt = 0; attempt < 100; attempt++) {
    bootstrap = await request(server.base, token, 'GET', '/api/bootstrap')
    completed = bootstrap.body.events.find((event) => event.event_id === input.event_id)
    if (completed?.url_label.status === 'classified') break
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  assert.equal(completed?.url_label.status, 'classified', server.diagnostics())
  assert.deepEqual(completed.url_label.categories, ['business'])
  assert.equal(completed.event_id, input.event_id)
  assert.equal(JSON.stringify(completed.decision), originalDecision)
  assert.equal(bootstrap.body.events.filter((event) => event.event_id === input.event_id).length, 1)
  let quiescent = false
  for (let attempt = 0; attempt < 100; attempt++) {
    const health = await (await fetch(`${server.base}/api/health`)).json()
    if (health.url_label_enrichment?.classified === 1 && health.url_label_enrichment?.active === 0) { quiescent = true; break }
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  assert.equal(quiescent, true, server.diagnostics())

  server.child.kill()
  await new Promise((resolve) => setTimeout(resolve, 100))
  server = await startManagement(dataDir, token, provider.url)
  bootstrap = await request(server.base, token, 'GET', '/api/bootstrap')
  assert.equal(bootstrap.body.events[0].url_label.status, 'classified')
  assert.equal(provider.state.calls, 1)
})
