import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('SIC identity takes precedence over legacy bearer during canary signing', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-navigation-canary-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const port = 19500 + Math.floor(Math.random() * 400)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'navigation-canary-test', THEMIS_REQUIRE_SIC: '0' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* server is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready)
  const admin = { Authorization: 'Bearer navigation-canary-test', 'Content-Type': 'application/json' }

  async function enroll(endpointID) {
    const activationResponse = await fetch(`${base}/api/endpoints/activations`, { method: 'POST', headers: admin, body: JSON.stringify({ endpoint_id: endpointID }) })
    assert.equal(activationResponse.status, 201)
    const activation = await activationResponse.json()
    const pair = generateKeyPairSync('ed25519')
    const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' })
    const response = await fetch(`${base}/api/endpoints/enroll`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ endpoint_id: endpointID, activation_token: activation.activation, public_key_pem: publicKey, hostname: endpointID, version: '0.1.26' }) })
    assert.equal(response.status, 201)
    return { endpointID, privateKey: pair.privateKey }
  }

  async function signedPolicy(identity) {
    const target = '/api/policies/signed'
    const method = 'GET'
    const body = Buffer.alloc(0)
    const timestamp = String(Math.floor(Date.now() / 1000))
    const nonce = randomBytes(16).toString('base64url')
    const signature = sign(null, Buffer.from(canonicalSICRequest({ method, target, timestamp, nonce, body })), identity.privateKey).toString('base64')
    const response = await fetch(base + target, { method, headers: { Authorization: 'Bearer navigation-canary-test', 'x-themis-endpoint-id': identity.endpointID, 'x-themis-timestamp': timestamp, 'x-themis-nonce': nonce, 'x-themis-signature': signature } })
    assert.equal(response.status, 200)
    return response.json()
  }

  const selected = await enroll('WIN11-CANARY')
  const other = await enroll('WIN11-OTHER')
  const settingsResponse = await fetch(`${base}/api/browser-sensor/settings`, { method: 'PATCH', headers: admin, body: JSON.stringify({ inspection_failure_mode: 'fail_closed', navigation_enforcement_enabled: false, navigation_enforcement_endpoint_ids: ['WIN11-CANARY'] }) })
  assert.equal(settingsResponse.status, 200)
  const selectedManifest = await signedPolicy(selected)
  const otherManifest = await signedPolicy(other)
  assert.equal(selectedManifest.browser_sensor.navigation_enforcement_enabled, true)
  assert.equal(otherManifest.browser_sensor.navigation_enforcement_enabled, false)
  assert.equal(selectedManifest.version, otherManifest.version)
  for (const manifest of [selectedManifest, otherManifest]) {
    assert.equal(manifest.browser_sensor.navigation_enforcement_endpoint_ids, undefined)
    assert.equal(manifest.browser_sensor_payload.includes('navigation_enforcement_endpoint_ids'), false)
  }
  const cleared = await fetch(`${base}/api/browser-sensor/settings`, { method: 'PATCH', headers: admin, body: JSON.stringify({ inspection_failure_mode: 'fail_closed', navigation_enforcement_enabled: false, navigation_enforcement_endpoint_ids: [] }) })
  assert.equal(cleared.status, 200)
  assert.equal((await signedPolicy(selected)).browser_sensor.navigation_enforcement_enabled, false)
})
