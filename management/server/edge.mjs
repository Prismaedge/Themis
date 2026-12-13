import http from 'node:http'
import https from 'node:https'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const hopByHop = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'])

function forwardedHeaders(headers) {
  const result = { ...headers }
  for (const name of Object.keys(result)) if (hopByHop.has(name.toLowerCase())) delete result[name]
  return result
}

export function createEdgeServer({ target = 'http://management:8787', secure = true, cert, key, ca, requireClientCertificate = false }) {
  const upstreamURL = new URL(target)
  if (upstreamURL.protocol !== 'http:' || upstreamURL.username || upstreamURL.password || upstreamURL.pathname !== '/') throw new Error('Management edge target must use isolated-network HTTP')
  if (requireClientCertificate && !ca) throw new Error('edge client-certificate authentication requires a CA')
  const handler = (req, res) => {
    const headers = forwardedHeaders(req.headers)
    headers.host = upstreamURL.host
    headers['x-forwarded-proto'] = req.socket.encrypted ? 'https' : 'http'
    const prior = req.headers['x-forwarded-for']
    headers['x-forwarded-for'] = [prior, req.socket.remoteAddress].filter(Boolean).join(', ')
    const upstream = http.request({
      hostname: upstreamURL.hostname, port: upstreamURL.port || 80,
      method: req.method, path: req.url, headers,
    }, (upstreamResponse) => {
      res.writeHead(upstreamResponse.statusCode || 502, upstreamResponse.statusMessage, forwardedHeaders(upstreamResponse.headers))
      upstreamResponse.pipe(res)
    })
    upstream.setTimeout(30_000, () => upstream.destroy(new Error('Management upstream timeout')))
    upstream.on('error', () => {
      if (res.headersSent) { res.destroy(); return }
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
      res.end(JSON.stringify({ error: 'Management upstream unavailable' }))
    })
    req.on('aborted', () => upstream.destroy())
    req.pipe(upstream)
  }
  const server = secure ? https.createServer({
    cert, key, ca, minVersion: 'TLSv1.2', requestCert: Boolean(ca), rejectUnauthorized: requireClientCertificate,
  }, handler) : http.createServer(handler)
  server.requestTimeout = 30_000
  server.headersTimeout = 10_000
  server.keepAliveTimeout = 5_000
  return server
}

function start() {
  const certFile = process.env.THEMIS_EDGE_TLS_CERT_FILE || ''
  const keyFile = process.env.THEMIS_EDGE_TLS_KEY_FILE || ''
  const caFile = process.env.THEMIS_EDGE_TLS_CA_FILE || ''
  if (!certFile || !keyFile) throw new Error('Management edge TLS certificate and key are required')
  const port = Number(process.env.THEMIS_EDGE_PORT || 8443)
  const server = createEdgeServer({
    target: process.env.THEMIS_EDGE_TARGET || 'http://management:8787',
    cert: readFileSync(certFile), key: readFileSync(keyFile), ca: caFile ? readFileSync(caFile) : undefined,
    requireClientCertificate: process.env.THEMIS_EDGE_TLS_REQUIRE_CLIENT_CERT === '1',
  })
  server.listen(port, '0.0.0.0', () => console.log(`Themis Management edge listening on https://0.0.0.0:${port}`))
  const shutdown = () => server.close(() => process.exit(0))
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) start()
