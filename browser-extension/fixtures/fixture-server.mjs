import http from 'node:http'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(fileURLToPath(import.meta.url))
const observations = []
const receipts = []
const statuses = new Set(['observed', 'incomplete', 'unavailable', 'blocked'])
const outcomes = new Set(['allowed', 'blocked', 'failed_open', 'received'])
const port = Number(process.env.THEMIS_FIXTURE_PORT || 8766)

function send(response, status, value, type = 'application/json') {
  response.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' })
  response.end(Buffer.isBuffer(value) ? value : typeof value === 'string' ? value : JSON.stringify(value))
}

async function body(request) {
  let data = ''
  for await (const chunk of request) {
    data += chunk
    if (data.length > 4096) throw new Error('request too large')
  }
  return JSON.parse(data)
}

const server = http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, 'http://127.0.0.1')
    if (request.method === 'GET' && url.pathname === '/health') return send(response, 200, { status: 'ok' })
    if (request.method === 'GET' && url.pathname === '/__results') return send(response, 200, { observations, receipts })
    if (request.method === 'POST' && url.pathname === '/__reset') {
      observations.length = 0
      receipts.length = 0
      return send(response, 200, { accepted: true })
    }
    if (request.method === 'POST' && url.pathname === '/__result') {
      const value = await body(request)
      if (!statuses.has(value.status) || !['gemini', 'microsoft_copilot'].includes(value.provider)) return send(response, 400, { error: 'invalid observation' })
      observations.push({
        provider: value.provider,
        status: value.status,
        reason_code: String(value.reason_code || '').slice(0, 64),
        decision_action: ['allow', 'observe', 'block'].includes(value.decision_action) ? value.decision_action : '',
        attempt_id: String(value.attempt_id || '').slice(0, 64),
        artifact_id: String(value.artifact_id || '').slice(0, 64),
      })
      return send(response, 202, { accepted: true })
    }
    if (request.method === 'POST' && url.pathname === '/__provider-receipt') {
      const value = await body(request)
      if (!['gemini', 'microsoft_copilot'].includes(value.provider) || typeof value.received_file !== 'boolean' || !outcomes.has(value.outcome)) {
        return send(response, 400, { error: 'invalid provider receipt' })
      }
      receipts.push({ provider: value.provider, received_file: value.received_file, outcome: value.outcome, file_count: Math.max(0, Math.min(100, Number(value.file_count) || 0)) })
      return send(response, 202, { accepted: true })
    }
    if (request.method === 'GET' && ['/gemini.html', '/copilot.html'].includes(url.pathname)) {
      const content = await readFile(path.join(root, url.pathname.slice(1)), 'utf8')
      return send(response, 200, content, 'text/html; charset=utf-8')
    }
    if (request.method === 'GET' && ['/text-bearing.pdf', '/image-only.pdf'].includes(url.pathname)) {
      return send(response, 200, await readFile(path.join(root, url.pathname.slice(1))), 'application/pdf')
    }
    return send(response, 404, { error: 'not found' })
  } catch {
    return send(response, 400, { error: 'invalid fixture request' })
  }
})

server.listen(port, '127.0.0.1', () => {
  console.log(`Themis fixture server listening on http://127.0.0.1:${port}`)
})
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => server.close(() => process.exit(0)))
}
