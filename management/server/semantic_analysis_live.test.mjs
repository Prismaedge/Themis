import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const example = JSON.parse(await readFile(new URL('../../observability/examples/semantic-analysis-request.example.json', import.meta.url), 'utf8'))

async function analyzerStub(handler) {
  const requests = []
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => {
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'))
      requests.push({ path: req.url, payload, authorization: req.headers.authorization || '' })
      const result = handler(payload)
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(result))
    })
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return { server, requests, url: `http://127.0.0.1:${server.address().port}` }
}

test('live SIC submission reaches Presidio and Guardrail asynchronously and returns observe-only results', async (t) => {
  const presidio = await analyzerStub(() => [{ entity_type: 'PERSON', start: 0, end: 8, score: 0.91 }])
  const guardrail = await analyzerStub(() => ({
    action: 'block', findings: [],
    intent: { label: 'sensitive_data_sharing', confidence: 0.82, model_version: 'stub-v1', evaluated_at: '2026-12-16T08:00:04.000Z' },
  }))
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-semantic-live-'))
  const pair = generateKeyPairSync('ed25519')
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [], policies: [], endpoints: [],
    sic_endpoints: [{ endpoint_id: example.endpoint_id, public_key_pem: pair.publicKey.export({ type: 'spki', format: 'pem' }), key_fingerprint: 'b'.repeat(64), status: 'active', enrolled_at: new Date().toISOString() }],
  }))
  const port = 25000 + Math.floor(Math.random() * 400)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: {
      ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1',
      THEMIS_MANAGEMENT_TOKEN: 'semantic-live-test', THEMIS_GUARDRAIL_TOKEN: 'semantic-live-test', THEMIS_SEMANTIC_ANALYSIS_ENABLED: '1', THEMIS_SEMANTIC_ENDPOINT_ALLOWLIST: example.endpoint_id,
      THEMIS_SEMANTIC_PRESIDIO_URL: `${presidio.url}/analyze`, THEMIS_SEMANTIC_GUARDRAIL_URL: `${guardrail.url}/evaluate`,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => {
    child.kill()
    await Promise.all([
      new Promise((resolve) => presidio.server.close(resolve)),
      new Promise((resolve) => guardrail.server.close(resolve)),
      rm(dataDir, { recursive: true, force: true }),
    ])
  })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, `Management did not start: ${diagnostics}`)
  const sic = async (method, target, input) => {
    const body = input === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(input))
    const timestamp = String(Math.floor(Date.now() / 1000))
    const nonce = randomBytes(16).toString('base64url')
    const canonical = canonicalSICRequest({ method, target, timestamp, nonce, body })
    const response = await fetch(`${base}${target}`, {
      method, body: input === undefined ? undefined : body,
      headers: {
        'Content-Type': 'application/json', 'X-Themis-Endpoint-Id': example.endpoint_id,
        'X-Themis-Timestamp': timestamp, 'X-Themis-Nonce': nonce,
        'X-Themis-Signature': sign(null, Buffer.from(canonical), pair.privateKey).toString('base64'),
      },
    })
    return { status: response.status, body: await response.json() }
  }
  const input = structuredClone(example)
  input.content.text = 'LIVE-SENSITIVE-PLAINTEXT'
  input.content.outbound_text = 'LIVE-SENSITIVE-PLAINTEXT'
  input.content.inbound_text = 'Synthetic provider response'
  assert.equal((await sic('POST', '/api/semantic-analysis/requests', input)).status, 202)
  let status = ''
  for (let attempt = 0; attempt < 80; attempt += 1) {
    const response = await sic('GET', `/api/semantic-analysis/requests/${input.analysis_id}`)
    status = response.body.status
    if (status === 'completed') break
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.equal(status, 'completed', `analysis did not complete: ${diagnostics}`)
  assert.equal(presidio.requests.length, 1)
  assert.equal(presidio.requests[0].path, '/analyze')
  assert.equal(presidio.requests[0].payload.text, 'LIVE-SENSITIVE-PLAINTEXT')
  assert.equal(guardrail.requests.length, 1)
  assert.equal(guardrail.requests[0].path, '/evaluate')
  assert.equal(guardrail.requests[0].payload.evaluation_mode, 'shadow')
  assert.equal(guardrail.requests[0].payload.turn.outbound_text, 'LIVE-SENSITIVE-PLAINTEXT')
  assert.equal(guardrail.requests[0].payload.turn.inbound_text, 'Synthetic provider response')
  assert.equal(guardrail.requests[0].authorization, 'Bearer semantic-live-test')
  const results = await fetch(`${base}/api/semantic-analysis/results?endpoint_id=${example.endpoint_id}`, { headers: { Authorization: 'Bearer semantic-live-test' } })
  const body = await results.json()
  assert.equal(body.count, 1)
  assert.equal(body.results[0].status, 'completed')
  assert.equal(body.results[0].results[0].findings[0].action, 'observe')
  assert.equal(body.results[0].results[1].findings[0].description.includes('no blocking'), true)
  assert.equal(body.results[0].results[1].intent.label, 'sensitive_data_sharing')
  assert.doesNotMatch(JSON.stringify(body), /LIVE-SENSITIVE-PLAINTEXT|ciphertext/)
  assert.doesNotMatch(await readFile(path.join(dataDir, 'store.json'), 'utf8'), /LIVE-SENSITIVE-PLAINTEXT/)
})
