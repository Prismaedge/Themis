import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const token = 'identity-integration-test'
const user = 'CONTOSO\\alex'

test('heartbeat identity reaches Endpoints, Sessions, Shadow AI, and Behavior through a gateway IP', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-identity-'))
  const port = 21000 + Math.floor(Math.random() * 1000)
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: token },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let errors = ''
  child.stderr.on('data', (chunk) => { errors = `${errors}${chunk}`.slice(-2000) })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  const base = `http://127.0.0.1:${port}`
  const request = async (pathname, method = 'GET', payload) => {
    const response = await fetch(base + pathname, {
      method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    })
    assert.ok(response.ok, `${method} ${pathname}: HTTP ${response.status}`)
    return response.json()
  }
  let healthy = false
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { healthy = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(healthy, `Management did not start: ${errors}`)
  const now = new Date().toISOString()
  await request('/api/endpoints/heartbeat', 'POST', {
    endpoint_id: 'WIN11-TEST', hostname: 'win11-test', user, ip_addresses: ['10.128.1.100'],
    os: 'Windows 11', version: '0.1.15', status: 'ok', last_seen: now, policy_hash: 'policy-v1', coverage: 'HTTPS mediated inspection',
  })
  await request('/api/events', 'POST', {
    event_id: 'evt-identity', endpoint_id: '10.128.1.100', occurred_at: now, redacted_text: '[synthetic redacted message]', policy_hash: 'policy-v1',
    decision: {
      id: 'flow-identity', session_id: 'session-identity', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: now,
      attribution: { provider: 'Synthetic AI', service_name: 'synthetic.example', channel: 'web_browser', evidence: 'decoded_message', confidence: 1, shadow_ai: true },
      content_fingerprint: 'identity-fixture',
      intent: { label: 'Research a synthetic topic', origin: 'declared', confidence: 1 }, findings: [],
      coverage: { mediated: true, content_inspected: true },
    },
  })
  await request('/api/events', 'POST', {
    event_id: 'browser-identity', endpoint_id: 'WIN11-TEST', occurred_at: now, policy_hash: 'policy-v1',
    decision: {
      id: 'browser-decision-identity', session_id: 'browser:attempt-identity', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: now,
      attribution: { provider: 'Synthetic AI', service_name: 'Synthetic AI', channel: 'browser_extension', evidence: 'native_messaging', confidence: 0.98 },
      findings: [],
      browser_evidence: {
        attempt_id: 'attempt-identity', artifact_id: 'artifact-identity', provider: 'synthetic_ai', action: 'submit', artifact_kind: 'prompt',
        content_sha256: 'identity-fixture', coverage: 'full', reason_code: 'ok', correlation_state: 'pending', captured_at: now, completed_at: now,
      },
    },
  })
  const bootstrap = await request('/api/bootstrap')
  assert.ok(bootstrap.endpoints.length > 0)
  assert.ok(bootstrap.endpoints.every((endpoint) => endpoint.user === user), 'canonical and IP-derived endpoint records must not remain unassigned')
  assert.equal(bootstrap.sessions.length, 1, 'registered endpoint aliases must not create a duplicate browser session')
  assert.equal(bootstrap.sessions[0].id, 'session-identity')
  assert.equal(bootstrap.sessions[0].endpoint_id, '10.128.1.100')
  assert.equal(bootstrap.sessions[0].browser_observations[0].correlation_state, 'matched')
  assert.equal(bootstrap.sessions[0].endpoint_user, user)
  assert.equal(bootstrap.shadow_ai_inventory[0].endpoint_user, user)
  assert.equal(bootstrap.behavior[0].endpoint_user, user)
  const behavior = await request('/api/behavior')
  assert.deepEqual(behavior.flows[0].users, [user])
  assert.equal(behavior.flows[0].session_refs[0].endpoint_user, user)
  assert.ok(!JSON.stringify(behavior).includes('[synthetic redacted message]'))
})
