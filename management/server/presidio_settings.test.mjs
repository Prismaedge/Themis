import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { defaultPresidioSettings, getPresidioSettings, updatePresidioSettings } from './presidio_settings.mjs'

async function firewall(t, handler) {
  const server = http.createServer(handler)
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  return `http://127.0.0.1:${server.address().port}/api/presidio/config`
}

test('Presidio settings are validated, applied, and persisted without exposing credentials', async (t) => {
  let received
  const endpoint = await firewall(t, (req, res) => {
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
  const settings = await updatePresidioSettings(store, {
    contextual_mode: 'strict', minimum_score: 0.5,
    entities: { DATE_TIME: { mode: 'suppress', minimum_score: 0.75 }, US_SSN: { mode: 'strict', minimum_score: 0.9 } },
  }, { endpoint, token: 'test-token' })
  assert.equal(settings.contextual_mode, 'strict')
  assert.equal(settings.person_mode, 'balanced')
  assert.equal(settings.minimum_score, 0.5)
  assert.equal(settings.entities.DATE_TIME.mode, 'suppress')
  assert.equal(settings.entities.US_SSN.minimum_score, 0.9)
  assert.ok(settings.updated_at)
  assert.deepEqual(received, {
    contextual_mode: 'strict', person_mode: 'balanced', minimum_score: 0.5,
    entities: { DATE_TIME: { mode: 'suppress', minimum_score: 0.75 }, US_SSN: { mode: 'strict', minimum_score: 0.9 } },
  })
  assert.equal(getPresidioSettings(store).contextual_mode, 'strict')
})

test('invalid settings never reach the Firewall and preserve the previous configuration', async (t) => {
  let requests = 0
  const endpoint = await firewall(t, (_req, res) => { requests += 1; res.writeHead(500); res.end('must not apply') })
  const store = { presidio_settings: { ...defaultPresidioSettings() } }
  await assert.rejects(updatePresidioSettings(store, { contextual_mode: 'invalid' }, { endpoint, token: 'test-token' }))
  await assert.rejects(updatePresidioSettings(store, { unsupported: true }, { endpoint, token: 'test-token' }))
  await assert.rejects(updatePresidioSettings(store, { minimum_score: 2 }, { endpoint, token: 'test-token' }))
  await assert.rejects(updatePresidioSettings(store, { entities: { 'invalid-name': { mode: 'strict' } } }, { endpoint, token: 'test-token' }))
  await assert.rejects(updatePresidioSettings(store, { entities: { PERSON: { mode: 'unknown' } } }, { endpoint, token: 'test-token' }))
  await assert.rejects(updatePresidioSettings(store, { entities: { PERSON: { minimum_score: 2 } } }, { endpoint, token: 'test-token' }))
  assert.equal(requests, 0)
  assert.deepEqual(store.presidio_settings, defaultPresidioSettings())
})

test('runtime rejection leaves Management settings unchanged', async (t) => {
  const endpoint = await firewall(t, (_req, res) => { res.writeHead(400, { 'Content-Type': 'application/json' }); res.end('{"error":"invalid"}') })
  const store = { presidio_settings: { ...defaultPresidioSettings() } }
  await assert.rejects(updatePresidioSettings(store, { contextual_mode: 'strict' }, { endpoint, token: 'test-token' }), /Firewall rejected/)
  assert.deepEqual(store.presidio_settings, defaultPresidioSettings())
})
