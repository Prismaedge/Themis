import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { defaultGuardrailSettings, getGuardrailSettings, updateGuardrailSettings } from './guardrail_settings.mjs'

async function guardrail(t, handler) {
  const server = http.createServer(handler)
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  return `http://127.0.0.1:${server.address().port}/api/guardrail/config`
}

test('Guardrail model settings are validated, applied, and persisted without credentials', async (t) => {
  let received
  const endpoint = await guardrail(t, (req, res) => {
    assert.equal(req.headers.authorization, 'Bearer test-token')
    let body = ''
    req.on('data', (chunk) => { body += chunk })
    req.on('end', () => {
      received = JSON.parse(body)
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(body)
    })
  })
  const store = {}
  const settings = await updateGuardrailSettings(store, { temperature: 0.2, threads: 2, finding_confidence: 0.75, thinking: false }, { endpoint, token: 'test-token' })
  assert.equal(settings.temperature, 0.2)
  assert.equal(settings.threads, 2)
  assert.equal(settings.finding_confidence, 0.75)
  assert.ok(settings.updated_at)
  assert.equal(received.num_predict, 192)
  assert.equal(received.updated_at, undefined)
  assert.equal(getGuardrailSettings(store).threads, 2)
})

test('invalid model settings never reach Guardrail and preserve the previous configuration', async (t) => {
  let requests = 0
  const endpoint = await guardrail(t, (_req, res) => { requests += 1; res.writeHead(500); res.end('must not apply') })
  const store = { guardrail_settings: { ...defaultGuardrailSettings() } }
  for (const patch of [{ threads: 32 }, { temperature: 2 }, { num_context: 512 }, { num_predict: 1000 }, { finding_confidence: 0.1 }, { keep_alive_seconds: 30 }, { thinking: 'yes' }, { unsupported: true }]) {
    await assert.rejects(updateGuardrailSettings(store, patch, { endpoint, token: 'test-token' }))
  }
  assert.equal(requests, 0)
  assert.deepEqual(store.guardrail_settings, defaultGuardrailSettings())
})

test('Guardrail runtime rejection leaves Management settings unchanged', async (t) => {
  const endpoint = await guardrail(t, (_req, res) => { res.writeHead(400, { 'Content-Type': 'application/json' }); res.end('{"error":"invalid"}') })
  const store = { guardrail_settings: { ...defaultGuardrailSettings() } }
  await assert.rejects(updateGuardrailSettings(store, { threads: 2 }, { endpoint, token: 'test-token' }), /Guardrail rejected/)
  assert.deepEqual(store.guardrail_settings, defaultGuardrailSettings())
})
