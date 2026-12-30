import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))

async function unknownProvider() {
  const state = { fail: false }
  const server = http.createServer((request, response) => {
    if (request.method !== 'POST' || request.url !== '/v1/verdict' || state.fail) {
      response.writeHead(503).end(); return
    }
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({ provider: 'test-provider', provider_version: 'v1', categories: ['unknown'], confidence: 0, expires_at: new Date(Date.now() + 60000).toISOString() }))
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return { url: `http://127.0.0.1:${server.address().port}`, state, close: () => new Promise((resolve) => server.close(resolve)) }
}

test('only SIC-originated verified unknown lookups create host-only candidates', async (t) => {
  const provider = await unknownProvider()
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-url-candidates-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [], policies: [], endpoints: [],
    url_verdict_settings: { relay_enabled: true, provider_url: provider.url, cache_days: 30, allow_stale: false },
  }))
  const port = 23500 + Math.floor(Math.random() * 400)
  const base = `http://127.0.0.1:${port}`
  const token = 'url-candidates-test'
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: {
      ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_DATABASE_URL: '', THEMIS_MANAGEMENT_PORT: String(port),
      THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: token, THEMIS_REQUIRE_SIC: '0',
      THEMIS_URL_VERDICT_TOKEN: '0123456789abcdef', THEMIS_URL_CLASSIFICATION_ENABLED: '1',
      THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'WIN11-CANDIDATE',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(async () => { child.kill(); await provider.close(); await rm(dataDir, { recursive: true, force: true }) })
  let ready = false
  for (let attempt = 0; attempt < 100; attempt++) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  assert.equal(ready, true)
  const admin = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }
  const activationResponse = await fetch(`${base}/api/endpoints/activations`, { method: 'POST', headers: admin, body: JSON.stringify({ endpoint_id: 'WIN11-CANDIDATE' }) })
  assert.equal(activationResponse.status, 201)
  const activation = await activationResponse.json()
  const pair = generateKeyPairSync('ed25519')
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' })
  const enrolled = await fetch(`${base}/api/endpoints/enroll`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ endpoint_id: 'WIN11-CANDIDATE', activation_token: activation.activation, public_key_pem: publicKey, hostname: 'WIN11-CANDIDATE', version: '0.1.30' }),
  })
  assert.equal(enrolled.status, 201)

  async function signedLookup(rawURL) {
    const target = '/api/url-verdict/lookup'
    const method = 'POST'
    const body = Buffer.from(JSON.stringify({ url: rawURL }))
    const timestamp = String(Math.floor(Date.now() / 1000))
    const nonce = randomBytes(16).toString('base64url')
    const signature = sign(null, Buffer.from(canonicalSICRequest({ method, target, timestamp, nonce, body })), pair.privateKey).toString('base64')
    const response = await fetch(base + target, {
      method, body,
      headers: {
        Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'x-themis-endpoint-id': 'WIN11-CANDIDATE',
        'x-themis-timestamp': timestamp, 'x-themis-nonce': nonce, 'x-themis-signature': signature,
      },
    })
    return { status: response.status, body: await response.json() }
  }

  const first = await signedLookup('https://www.example.co.uk/path?private=1')
  assert.equal(first.status, 200, JSON.stringify(first.body))
  assert.deepEqual(first.body.categories, ['unknown'])
  let list = await (await fetch(`${base}/api/url-classification/candidates`, { headers: admin })).json()
  assert.equal(list.entries.length, 1)
  assert.equal(list.entries[0].host, 'www.example.co.uk')
  assert.equal(list.entries[0].occurrence_count, 1)
  assert.equal(JSON.stringify(list).includes('private=1'), false)
  assert.equal(JSON.stringify(list).includes('WIN11-CANDIDATE'), false)

  const adminLookup = await fetch(`${base}/api/url-verdict/lookup`, { method: 'POST', headers: admin, body: JSON.stringify({ url: 'https://www.example.co.uk/admin' }) })
  assert.equal(adminLookup.status, 200)
  list = await (await fetch(`${base}/api/url-classification/candidates`, { headers: admin })).json()
  assert.equal(list.entries[0].occurrence_count, 1)
  await signedLookup('https://www.example.co.uk/endpoint')
  list = await (await fetch(`${base}/api/url-classification/candidates`, { headers: admin })).json()
  assert.equal(list.entries[0].occurrence_count, 2)

  provider.state.fail = true
  const failed = await signedLookup('https://failure.example/')
  assert.equal(failed.status, 503)
  list = await (await fetch(`${base}/api/url-classification/candidates`, { headers: admin })).json()
  assert.equal(list.entries.length, 1)
  assert.equal(JSON.stringify(list).includes('failure.example'), false)
  const jobs = await (await fetch(`${base}/api/url-classification/jobs`, { headers: admin })).json()
  assert.equal(jobs.entries.length, 0)
  const health = await (await fetch(`${base}/api/health`)).json()
  assert.deepEqual(health.url_classification.collection, { enabled: true, allowlisted_endpoints: 1 })
  assert.deepEqual(health.url_classification.worker, { enabled: false })
})
