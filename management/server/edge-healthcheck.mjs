import https from 'node:https'

const request = https.get({
  hostname: '127.0.0.1', port: 8443, path: '/api/health', timeout: 5000,
  // Loopback container health only; endpoints verify the configured CA.
  rejectUnauthorized: false, minVersion: 'TLSv1.2',
}, (response) => {
  response.resume()
  process.exit(response.statusCode === 200 ? 0 : 1)
})
request.on('timeout', () => { request.destroy(); process.exit(1) })
request.on('error', () => process.exit(1))
