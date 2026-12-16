import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const example = JSON.parse(await readFile(new URL('../../observability/examples/semantic-analysis-request.example.json', import.meta.url), 'utf8'))

test('semantic analysis SIC routes authenticate before parsing and preserve privacy', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-semantic-routes-'))
  const pair = generateKeyPairSync('ed25519')
  const endpointID = example.endpoint_id
  const store = {
    version: 1, events: [], policies: [], endpoints: [],
    sic_endpoints: [{ endpoint_id: endpointID, public_key_pem: pair.publicKey.export({ type: 'spki', format: 'pem' }), key_fingerprint: 'a'.repeat(64), status: 'active', enrolled_at: new Date().toISOString() }],
  }
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify(store))
  const port = 24000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'semantic-routes-test', THEMIS_SEMANTIC_ANALYSIS_DISABLE_WORKER: '1', THEMIS_SEMANTIC_ANALYSIS_ENABLED: '1', THEMIS_SEMANTIC_ENDPOINT_ALLOWLIST: example.endpoint_id },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, `Management did not start: ${diagnostics}`)
  const adminRequest = async (method, route, input) => {
    const response = await fetch(`${base}${route}`, { method, headers: { Authorization: 'Bearer semantic-routes-test', 'Content-Type': 'application/json' }, body: input === undefined ? undefined : JSON.stringify(input) })
    return { status: response.status, body: await response.json() }
  }
  const defaults = await adminRequest('GET', '/api/semantic-analysis/settings')
  assert.equal(defaults.status, 200)
  assert.equal(defaults.body.enabled, false)
  const enabled = await adminRequest('PATCH', '/api/semantic-analysis/settings', { enabled: true, endpoint_ids: [endpointID], retention_seconds: 120 })
  assert.equal(enabled.status, 200)
  const signed = await adminRequest('GET', '/api/policies/signed')
  assert.equal(signed.status, 200)
  assert.equal(signed.body.semantic_analysis.enabled, true)
  assert.deepEqual(signed.body.semantic_analysis.endpoint_ids, [endpointID])
  assert.ok(signed.body.semantic_analysis_signature)
  assert.ok(signed.body.semantic_analysis_payload.includes(endpointID))

  const sic = async (method, target, input, options = {}) => {
    const body = options.rawBody || (input === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(input)))
    const timestamp = String(Math.floor(Date.now() / 1000))
    const nonce = options.nonce || randomBytes(16).toString('base64url')
    const canonical = canonicalSICRequest({ method, target, timestamp, nonce, body })
    const headers = {
      'Content-Type': 'application/json',
      'X-Themis-Endpoint-Id': options.endpointID || endpointID,
      'X-Themis-Timestamp': timestamp,
      'X-Themis-Nonce': nonce,
      'X-Themis-Signature': sign(null, Buffer.from(canonical), pair.privateKey).toString('base64'),
    }
    const response = await fetch(`${base}${target}`, { method, headers, body: input === undefined && !options.rawBody ? undefined : body })
    return { status: response.status, body: await response.json(), headers }
  }

  const input = structuredClone(example)
  input.content.text = 'ROUTE-SENSITIVE-PLAINTEXT'
  input.content.outbound_text = input.content.text
  const submitted = await sic('POST', '/api/semantic-analysis/requests', input)
  assert.equal(submitted.status, 202)
  const duplicate = await sic('POST', '/api/semantic-analysis/requests', input)
  assert.equal(duplicate.status, 200)
  assert.equal(duplicate.body.duplicate, true)
  const replay = await sic('POST', '/api/semantic-analysis/requests', input, { nonce: duplicate.headers['X-Themis-Nonce'] })
  assert.equal(replay.status, 401, 'the same SIC nonce must be rejected')

  const changed = structuredClone(input)
  changed.content.text = 'different-route-content'
  const conflict = await sic('POST', '/api/semantic-analysis/requests', changed)
  assert.equal(conflict.status, 409)
  const wrongIdentity = structuredClone(input)
  wrongIdentity.analysis_id = '4f0ea805-c4ac-4e4c-9e14-4f95b1e45d01'
  wrongIdentity.endpoint_id = 'OTHER-ENDPOINT'
  assert.equal((await sic('POST', '/api/semantic-analysis/requests', wrongIdentity)).status, 401)
  const invalid = structuredClone(input)
  invalid.analysis.engines = []
  assert.equal((await sic('POST', '/api/semantic-analysis/requests', invalid)).status, 400)
  assert.equal((await sic('POST', '/api/semantic-analysis/requests', undefined, { rawBody: Buffer.from('{invalid json') })).status, 400)
  assert.equal((await sic('POST', '/api/semantic-analysis/requests', undefined, { rawBody: Buffer.alloc(1_048_577, 97) })).status, 413)

  const status = await sic('GET', `/api/semantic-analysis/requests/${input.analysis_id}`)
  assert.equal(status.status, 200)
  assert.equal(status.body.status, 'queued')
  assert.doesNotMatch(JSON.stringify(status.body), /ciphertext|ROUTE-SENSITIVE-PLAINTEXT/)
  const cancelled = await sic('POST', `/api/semantic-analysis/requests/${input.analysis_id}/cancel`, {})
  assert.equal(cancelled.status, 200)
  assert.equal(cancelled.body.status, 'cancelled')
  assert.equal(cancelled.body.raw_content_retained, false)

  const results = await fetch(`${base}/api/semantic-analysis/results?endpoint_id=${endpointID}`, { headers: { Authorization: 'Bearer semantic-routes-test' } })
  assert.equal(results.status, 200)
  const resultBody = await results.json()
  assert.equal(resultBody.count, 1)
  assert.equal(resultBody.results[0].status, 'cancelled')
  assert.equal(resultBody.results[0].content_handling.raw_content_retained, false)
  assert.doesNotMatch(JSON.stringify(resultBody), /ROUTE-SENSITIVE-PLAINTEXT|ciphertext/)
  const summary = await fetch(`${base}/api/semantic-analysis/summary`, { headers: { Authorization: 'Bearer semantic-routes-test' } })
  assert.equal(summary.status, 200)
  const summaryBody = await summary.json()
  assert.equal(summaryBody.queue_depth, 0)
  assert.equal(summaryBody.results_total, 1)
  assert.equal(summaryBody.raw_content_pending, 0)
  assert.equal(summaryBody.endpoint_allowlist_enabled, true)
  assert.equal(summaryBody.endpoint_allowlist_count, 1)
  const unauthenticated = await fetch(`${base}/api/semantic-analysis/results`)
  assert.equal(unauthenticated.status, 401)
  const persisted = await readFile(path.join(dataDir, 'store.json'), 'utf8')
  assert.doesNotMatch(persisted, /ROUTE-SENSITIVE-PLAINTEXT/)
})
