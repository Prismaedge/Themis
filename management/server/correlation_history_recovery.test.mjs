import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const token = 'correlation-history-recovery-test'
const at = '2026-12-17T06:39:00.000Z'
function browser(attempt, artifact, seconds) {
  return {
    event_id: `browser:${attempt}`, endpoint_id: 'NGHKPC1002', occurred_at: `2026-12-17T06:39:${String(seconds).padStart(2, '0')}Z`,
    decision: {
      id: `browser-decision:${attempt}`, session_id: `browser:${attempt}`, verdict: 'allow', transport: 'http', direction: 'outbound', created_at: at,
      attribution: { provider: 'Gemini' }, findings: [],
      browser_evidence: { attempt_id: attempt, artifact_id: artifact, provider: 'gemini', action: 'submit', artifact_kind: 'prompt', content_sha256: 'history-hash', coverage: 'full', reason_code: 'ok', correlation_state: 'ambiguous', captured_at: at, completed_at: at },
    },
  }
}
const network = {
  event_id: 'network-history-primary', endpoint_id: '10.128.1.100', occurred_at: '2026-12-17T06:39:46.000Z', redacted_text: '[synthetic request]',
  decision: { id: 'network-history-request', session_id: 'c_0123456789abcdef', verdict: 'allow', transport: 'http', direction: 'outbound', created_at: at, attribution: { provider: 'Gemini' }, content_fingerprint: 'history-hash', findings: [], coverage: { mediated: true, content_inspected: true } },
}
const response = {
  event_id: 'network-history-response', endpoint_id: '10.128.1.100', occurred_at: '2026-12-17T06:39:47.000Z', redacted_text: '[synthetic response]',
  decision: { id: 'network-history-response', session_id: 'c_0123456789abcdef', verdict: 'allow', transport: 'http', direction: 'inbound', created_at: at, attribution: { provider: 'Gemini' }, findings: [], coverage: { mediated: true, content_inspected: true } },
}

test('startup repairs historical ambiguous attempts into one complete stable session', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-correlation-history-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [browser('attempt-first', 'artifact-first', 26), browser('attempt-second', 'artifact-second', 33), network, response],
    policies: [], endpoints: [{ id: 'NGHKPC1002', hostname: 'NGHKPC1002', ip_addresses: ['10.128.1.100'], user: 'CONTOSO\\alex' }],
  }))
  const port = 23000 + Math.floor(Math.random() * 1000)
  const base = `http://127.0.0.1:${port}`
  let child
  const start = async () => {
    child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
      env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_DATABASE_URL: '', THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: token },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let errors = ''
    child.stderr.on('data', (chunk) => { errors = `${errors}${chunk}`.slice(-2000) })
    for (let attempt = 0; attempt < 80; attempt++) {
      try { if ((await fetch(`${base}/api/health`)).ok) return } catch { /* starting */ }
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    throw new Error(`Management did not start: ${errors}`)
  }
  const verify = async () => {
    const reply = await fetch(`${base}/api/bootstrap`, { headers: { Authorization: `Bearer ${token}` } })
    assert.ok(reply.ok)
    const body = await reply.json()
    const relevant = body.sessions.filter((session) => session.id === 'c_0123456789abcdef' || session.id.startsWith('browser:attempt-'))
    assert.equal(relevant.length, 1)
    assert.equal(relevant[0].id, 'c_0123456789abcdef')
    assert.equal(relevant[0].message_count, 2)
    assert.equal(relevant[0].browser_observations.length, 1)
    assert.equal(relevant[0].browser_observations[0].attempt_id, 'attempt-second')
    assert.equal(relevant[0].browser_observations[0].correlation_state, 'matched')
    const first = body.events.find((event) => event.event_id === 'browser:attempt-first')
    const second = body.events.find((event) => event.event_id === 'browser:attempt-second')
    assert.equal(first.decision.browser_evidence.correlation_state, 'superseded')
    assert.equal(first.decision.browser_evidence.matched_attempt_id, 'attempt-second')
    assert.equal(second.decision.browser_evidence.correlation_state, 'matched')
  }
  t.after(async () => {
    if (child && child.exitCode === null) { child.kill(); await once(child, 'exit') }
    await rm(dataDir, { recursive: true, force: true })
  })
  await start()
  await verify()
  child.kill()
  await once(child, 'exit')
  await start()
  await verify()
})
