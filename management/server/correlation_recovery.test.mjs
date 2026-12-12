import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const token = 'correlation-recovery-test'

test('matched browser evidence remains matched after Management restart', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-correlation-recovery-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const port = 22000 + Math.floor(Math.random() * 1000)
  const base = `http://127.0.0.1:${port}`
  let child
  const start = async () => {
    child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
      env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: token },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let errors = ''
    child.stderr.on('data', (chunk) => { errors = `${errors}${chunk}`.slice(-2000) })
    for (let attempt = 0; attempt < 80; attempt += 1) {
      try { if ((await fetch(`${base}/api/health`)).ok) return } catch { /* starting */ }
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    throw new Error(`Management did not start: ${errors}`)
  }
  const request = async (pathname, method = 'GET', payload) => {
    const response = await fetch(base + pathname, {
      method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    })
    assert.ok(response.ok, `${method} ${pathname}: HTTP ${response.status}`)
    return response.json()
  }
  const now = new Date().toISOString()
  t.after(async () => {
    if (child && child.exitCode === null) { child.kill(); await once(child, 'exit') }
    await rm(dataDir, { recursive: true, force: true })
  })
  await start()
  await request('/api/endpoints/heartbeat', 'POST', { endpoint_id: 'WIN11-CORR', hostname: 'WIN11-CORR', user: 'CONTOSO\\alex', ip_addresses: ['10.128.1.100'], status: 'ok', last_seen: now })
  await request('/api/events', 'POST', {
    event_id: 'browser:attempt-recovery', endpoint_id: 'WIN11-CORR', occurred_at: now,
    decision: {
      id: 'browser-decision-recovery', session_id: 'browser:attempt-recovery', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: now,
      attribution: { provider: 'Gemini' }, findings: [],
      browser_evidence: { attempt_id: 'attempt-recovery', artifact_id: 'artifact-recovery', provider: 'gemini', action: 'submit', artifact_kind: 'prompt', content_sha256: 'recovery-hash', coverage: 'full', reason_code: 'ok', correlation_state: 'pending', captured_at: now, completed_at: now },
    },
  })
  await request('/api/events', 'POST', {
    event_id: 'evt-network-recovery', endpoint_id: '10.128.1.100', occurred_at: now, redacted_text: '[synthetic recovery]',
    decision: {
      id: 'network-decision-recovery', session_id: 'c_0123456789abcdef', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: now,
      attribution: { provider: 'Gemini' }, content_fingerprint: 'recovery-hash', findings: [], coverage: { mediated: true, content_inspected: true },
    },
  })
  const before = await request('/api/sessions/c_0123456789abcdef?endpoint_id=10.128.1.100')
  assert.equal(before.browser_observations[0].correlation_state, 'matched')
  child.kill()
  await once(child, 'exit')
  await start()
  const after = await request('/api/sessions/c_0123456789abcdef?endpoint_id=10.128.1.100')
  assert.equal(after.browser_observations[0].correlation_state, 'matched', 'matched browser state must survive restart')
  assert.equal(after.browser_observations[0].matched_event_id, 'evt-network-recovery')
})
