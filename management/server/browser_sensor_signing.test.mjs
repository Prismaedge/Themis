import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('browser sensor settings are included in a separately signed manifest', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-signing-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [], policies: [], endpoints: [],
    reviewed_url_classifications: {
      revision: 7,
      updated_at: '2099-01-01T00:00:00.000Z',
      entries: [{ id: 'rv-signing-fixture', host: 'bet.hkjc.com', url_scope: 'host', categories: ['gambling'], comment: '', source: 'manual', status: 'approved', created_at: '2026-12-24T00:00:00.000Z', updated_at: '2026-12-24T00:00:00.000Z', revision: 7 }],
      audit: [],
      publication: { published_revision: 0, status: 'never', error_class: '', updated_at: '' },
    },
  }))
  const port = 19000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'browser-signing-test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* server is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, `Management did not start: ${diagnostics}`)
  const settings = await fetch(`${base}/api/browser-sensor/settings`, {
    method: 'PATCH', headers: { Authorization: 'Bearer browser-signing-test', 'Content-Type': 'application/json' },
    body: JSON.stringify({ inspection_failure_mode: 'fail_closed' }),
  })
  assert.equal(settings.status, 200)
  const channelPolicy = await fetch(`${base}/api/channel-policies/browser-uploads`, {
    method: 'PATCH', headers: { Authorization: 'Bearer browser-signing-test', 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: true, action: 'warn', warning_text: 'Synthetic policy warning', override_allowed: true, override_reason_required: true }),
  })
  assert.equal(channelPolicy.status, 200)
  const response = await fetch(`${base}/api/policies/signed`, { headers: { Authorization: 'Bearer browser-signing-test' } })
  const manifest = await response.json()
  assert.equal(response.status, 200)
  assert.equal(manifest.browser_sensor.inspection_failure_mode, 'fail_closed')
  assert.equal(manifest.browser_sensor.navigation_enforcement_enabled, false)
  assert.equal(manifest.browser_sensor.download_enforcement_enabled, false)
  assert.equal(manifest.browser_sensor.url_verdict_relay_enabled, false)
  assert.equal(manifest.browser_sensor.url_verdict_cache_days, 30)
  assert.equal(manifest.browser_sensor.url_verdict_allow_stale, true)
  assert.equal(manifest.url_verdict_revision, 7)
  assert.equal(manifest.url_verdict_revision_payload, `${manifest.version}\n7`)
  assert.equal(Buffer.from(manifest.url_verdict_revision_signature, 'base64').length, 64)
  assert.equal(Object.hasOwn(manifest.browser_sensor, 'url_verdict_revision'), false)
  assert.equal(manifest.version, '2099-01-01T00:00:00.000Z')
  assert.equal(manifest.browser_sensor_payload, `${manifest.version}\n${JSON.stringify(manifest.browser_sensor)}`)
  assert.equal(typeof manifest.browser_sensor_signature, 'string')
  assert.equal(Buffer.from(manifest.browser_sensor_signature, 'base64').length, 64)
  const uploadPolicy = manifest.channel_policies.find((policy) => policy.id === 'browser-uploads')
  assert.equal(uploadPolicy.action, 'warn')
  assert.equal(uploadPolicy.override_reason_required, true)
  assert.equal(manifest.channel_policies_payload, `${manifest.version}\n${JSON.stringify(manifest.channel_policies)}`)
  assert.equal(Buffer.from(manifest.channel_policies_signature, 'base64').length, 64)
})
