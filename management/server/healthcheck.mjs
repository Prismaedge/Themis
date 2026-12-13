import http from 'node:http'
import https from 'node:https'

const secure = Boolean(process.env.THEMIS_MANAGEMENT_TLS_CERT_FILE)
const client = secure ? https : http
const request = client.get({
  hostname: '127.0.0.1', port: 8787, path: '/api/health', timeout: 5000,
  // Container health is loopback-only; endpoint clients still verify the pinned CA.
  rejectUnauthorized: false,
}, (response) => {
  response.resume()
  process.exit(response.statusCode === 200 ? 0 : 1)
})
request.on('timeout', () => { request.destroy(); process.exit(1) })
request.on('error', () => process.exit(1))
