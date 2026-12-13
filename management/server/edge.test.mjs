import assert from 'node:assert/strict'
import http from 'node:http'
import { once } from 'node:events'
import test from 'node:test'
import { createEdgeServer } from './edge.mjs'

async function listen(server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

test('management edge preserves signed method, target, headers, and exact body', async (t) => {
  let received
  const upstream = http.createServer((req, res) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => {
      received = { method: req.method, url: req.url, body: Buffer.concat(chunks).toString('utf8'), headers: req.headers }
      res.writeHead(202, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
      res.end('{"accepted":true}')
    })
  })
  const upstreamPort = await listen(upstream)
  const edge = createEdgeServer({ target: `http://127.0.0.1:${upstreamPort}`, secure: false })
  const edgePort = await listen(edge)
  t.after(() => { edge.close(); upstream.close() })

  const body = '{ "endpoint_id": "WIN11-TEST", "text": "signed spacing" }\n'
  const response = await fetch(`http://127.0.0.1:${edgePort}/api/events?endpoint_id=WIN11%2DTEST&next=%2Fraw`, {
    method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-Themis-Signature': 'synthetic-signature' },
  })
  assert.equal(response.status, 202)
  assert.deepEqual(await response.json(), { accepted: true })
  assert.equal(received.method, 'POST')
  assert.equal(received.url, '/api/events?endpoint_id=WIN11%2DTEST&next=%2Fraw')
  assert.equal(received.body, body)
  assert.equal(received.headers['x-themis-signature'], 'synthetic-signature')
  assert.equal(received.headers['x-forwarded-proto'], 'http')
  assert.equal(received.headers.host, `127.0.0.1:${upstreamPort}`)
})

test('management edge validates trust configuration and returns safe upstream errors', async (t) => {
  assert.throws(() => createEdgeServer({ target: 'https://management:8787', secure: false }), /isolated-network HTTP/)
  assert.throws(() => createEdgeServer({ secure: false, requireClientCertificate: true }), /requires a CA/)
  const edge = createEdgeServer({ target: 'http://127.0.0.1:1', secure: false })
  const edgePort = await listen(edge)
  t.after(() => edge.close())
  const response = await fetch(`http://127.0.0.1:${edgePort}/api/health`)
  assert.equal(response.status, 502)
  assert.deepEqual(await response.json(), { error: 'Management upstream unavailable' })
})
