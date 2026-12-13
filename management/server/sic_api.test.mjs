import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const port = 18889
const base = `http://127.0.0.1:${port}`

function event(id) {
  return {
    event_id: id, endpoint_id: 'WIN11-SIC', occurred_at: new Date().toISOString(), policy_hash: 'policy-v1',
    decision: { id, verdict: 'allow', transport: 'http', direction: 'outbound', attribution: { provider: 'OpenAI', shadow_ai: true }, findings: [] },
  }
}

test('SIC API protects enrollment, policy, heartbeat, events, updates, and downloads', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-sic-api-'))
  const downloadDir = path.join(dataDir, 'downloads')
  await mkdir(path.join(downloadDir, 'agent'), { recursive: true })
  const binary = Buffer.from('synthetic-themis-agent-binary')
  await writeFile(path.join(downloadDir, 'agent', 'themis-agent.exe'), binary)
  await writeFile(path.join(downloadDir, 'Themis-Gateway-CA.pem'), 'synthetic-gateway-ca')
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_DOWNLOAD_DIR: downloadDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'integration-test', THEMIS_REQUIRE_SIC: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let healthy = false
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { healthy = true; break } } catch { /* server is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(healthy, 'management server starts')

  const admin = { Authorization: 'Bearer integration-test', 'Content-Type': 'application/json' }
  const activationResult = await fetch(`${base}/api/endpoints/activations`, { method: 'POST', headers: admin, body: JSON.stringify({ endpoint_id: 'WIN11-SIC' }) })
  assert.equal(activationResult.status, 201)
  const activation = await activationResult.json()
  assert.ok(activation.activation)
  const pair = generateKeyPairSync('ed25519')
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' })
  const enrollmentResult = await fetch(`${base}/api/endpoints/enroll`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ endpoint_id: 'WIN11-SIC', activation_token: activation.activation, public_key_pem: publicKey, hostname: 'WIN11-SIC', version: '0.1.22' }),
  })
  assert.equal(enrollmentResult.status, 201)
  const enrollment = await enrollmentResult.json()
  assert.equal(enrollment.settings.heartbeat_interval_seconds, 60)

  async function signed(pathname, { method = 'POST', value, legacy = false, replay = false } = {}) {
    const body = value === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(value))
    const timestamp = String(Math.floor(Date.now() / 1000))
    const nonce = replay ? 'fixed-replay-nonce-0001' : randomBytes(16).toString('base64url')
    const target = pathname
    const headers = { 'Content-Type': 'application/json' }
    if (!legacy) {
      const signature = sign(null, Buffer.from(canonicalSICRequest({ method, target, timestamp, nonce, body })), pair.privateKey).toString('base64')
      Object.assign(headers, { 'x-themis-endpoint-id': 'WIN11-SIC', 'x-themis-timestamp': timestamp, 'x-themis-nonce': nonce, 'x-themis-signature': signature })
    }
    return fetch(base + pathname, { method, headers, body: method === 'GET' ? undefined : body })
  }

  const heartbeat = { endpoint_id: 'WIN11-SIC', hostname: 'WIN11-SIC', version: '0.1.22', status: 'ok', policy_hash: 'policy-v1', policy_status: 'current', compliance: 'compliant' }
  assert.equal((await signed('/api/endpoints/heartbeat', { value: heartbeat, legacy: true })).status, 401)
  const heartbeatResult = await signed('/api/endpoints/heartbeat', { value: heartbeat, replay: true })
  assert.equal(heartbeatResult.status, 202)
  assert.equal((await heartbeatResult.json()).settings.event_batch_size, 100)
  assert.equal((await signed('/api/endpoints/heartbeat', { value: heartbeat, replay: true })).status, 401)
  assert.equal((await signed('/api/policies/signed', { method: 'GET' })).status, 200)
  assert.equal((await signed('/api/agent/manifest', { method: 'GET', legacy: true })).status, 401)
  const manifestResponse = await signed('/api/agent/manifest', { method: 'GET' })
  assert.equal(manifestResponse.status, 200)
  const manifest = await manifestResponse.json()
  assert.equal(manifest.version, '0.1.22')
  assert.equal(manifest.url, '/downloads/agent/themis-agent.exe')
  assert.ok(manifest.signature)
  const updateKey = await signed('/api/agent/update-key', { method: 'GET' })
  assert.equal(updateKey.status, 200)
  assert.match(await updateKey.text(), /PUBLIC KEY/)
  const gatewayCA = await signed('/api/gateway/ca', { method: 'GET' })
  assert.equal(gatewayCA.status, 200)
  assert.equal(await gatewayCA.text(), 'synthetic-gateway-ca')
  assert.equal((await signed('/downloads/agent/themis-agent.exe', { method: 'GET', legacy: true })).status, 401)
  const download = await signed('/downloads/agent/themis-agent.exe', { method: 'GET' })
  assert.equal(download.status, 200)
  assert.deepEqual(Buffer.from(await download.arrayBuffer()), binary)
  const bearerAdmin = { Authorization: 'Bearer integration-test' }
  assert.equal((await fetch(`${base}/api/agent/manifest`, { headers: bearerAdmin })).status, 401)
  assert.equal((await fetch(`${base}/downloads/agent/themis-agent.exe`, { headers: bearerAdmin })).status, 401)
  const basicAdmin = { Authorization: `Basic ${Buffer.from('themis:integration-test').toString('base64')}` }
  assert.equal((await fetch(`${base}/api/agent/manifest`, { headers: basicAdmin })).status, 200)
  assert.equal((await fetch(`${base}/downloads/agent/themis-agent.exe`, { headers: basicAdmin })).status, 200)
  assert.equal((await signed('/api/events', { value: event('evt-sic-1') })).status, 202)
  const batch = await signed('/api/events/batch', { value: { events: [event('evt-sic-2'), event('evt-sic-3')] } })
  assert.equal(batch.status, 202)
  assert.deepEqual(await batch.json(), { accepted: true, count: 2, duplicates: 0 })

  const bootstrap = await (await fetch(`${base}/api/bootstrap`, { headers: admin })).json()
  const endpoint = bootstrap.endpoints.find((item) => item.id === 'WIN11-SIC')
  assert.equal(endpoint.trust, 'established')
  assert.equal(endpoint.policy_status, 'current')
  assert.equal(endpoint.compliance, 'compliant')

  assert.equal((await fetch(`${base}/api/endpoints/WIN11-SIC/revoke`, { method: 'POST', headers: admin })).status, 200)
  assert.equal((await signed('/api/endpoints/heartbeat', { value: heartbeat })).status, 401)
  assert.equal((await signed('/api/agent/manifest', { method: 'GET' })).status, 401)
  assert.equal((await signed('/downloads/agent/themis-agent.exe', { method: 'GET' })).status, 401)
})
