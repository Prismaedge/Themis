import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { spawn } from 'node:child_process'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${server.address().port}`
}

test('URL verdict lookup uses SIC and never persists the destination', async (t) => {
  const providerCalls = []
  const provider = http.createServer((req, res) => {
    let body = ''
    req.on('data', (chunk) => { body += chunk })
    req.on('end', () => {
      providerCalls.push({ path: req.url, token: req.headers.authorization, body })
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ provider: 'themis-open-verdict', provider_version: 'v1', categories: ['gambling'], confidence: 0, expires_at: new Date(Date.now() + 900000).toISOString() }))
    })
  })
  const providerURL = await listen(provider)
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-verdict-relay-'))
  const keys = generateKeyPairSync('ed25519')
  const endpointID = 'NGHKPC1002'
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [], policies: [], endpoints: [],
    sic_endpoints: [{ endpoint_id: endpointID, public_key_pem: keys.publicKey.export({ type: 'spki', format: 'pem' }), key_fingerprint: 'test', status: 'active' }],
    url_verdict_settings: { relay_enabled: true, provider_url: providerURL, cache_days: 30, allow_stale: true },
  }))
  const port = 22000 + Math.floor(Math.random() * 500)
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'admin-test', THEMIS_REQUIRE_SIC: '1', THEMIS_URL_VERDICT_TOKEN: 'provider-test-token' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => {
    child.kill()
    await new Promise((resolve) => provider.close(resolve))
    await rm(dataDir, { recursive: true, force: true })
  })
  let ready = false
  for (let attempt = 0; attempt < 100; attempt++) {
    try { if ((await fetch(`http://127.0.0.1:${port}/api/health`)).ok) { ready = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, diagnostics)
  const destination = 'https://gambling.example/'
  const body = Buffer.from(JSON.stringify({ url: destination }))
  const timestamp = String(Math.floor(Date.now() / 1000))
  const nonce = randomBytes(16).toString('base64url')
  const target = '/api/url-verdict/lookup'
  const signature = sign(null, Buffer.from(canonicalSICRequest({ method: 'POST', target, timestamp, nonce, body })), keys.privateKey).toString('base64')
  const response = await fetch(`http://127.0.0.1:${port}${target}`, {
    method: 'POST', body,
    headers: { 'Content-Type': 'application/json', 'x-themis-endpoint-id': endpointID, 'x-themis-timestamp': timestamp, 'x-themis-nonce': nonce, 'x-themis-signature': signature },
  })
  assert.equal(response.status, 200)
  const verdict = await response.json()
  assert.deepEqual(verdict.categories, ['gambling'])
  assert.equal(providerCalls.length, 1)
  assert.equal(providerCalls[0].token, 'Bearer provider-test-token')
  assert.equal(JSON.parse(providerCalls[0].body).url, destination)
  const tampered = await fetch(`http://127.0.0.1:${port}${target}`, {
    method: 'POST', body: Buffer.from(JSON.stringify({ url: 'https://other.example/' })),
    headers: { 'Content-Type': 'application/json', 'x-themis-endpoint-id': endpointID, 'x-themis-timestamp': timestamp, 'x-themis-nonce': nonce, 'x-themis-signature': signature },
  })
  assert.equal(tampered.status, 401)
  assert.equal(providerCalls.length, 1)
  const persisted = await readFile(path.join(dataDir, 'store.json'), 'utf8')
  assert.equal(persisted.includes('gambling.example'), false)
  assert.equal(persisted.includes('other.example'), false)
})
