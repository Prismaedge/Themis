const https = require('https')
const http = require('http')
const fs = require('fs')

const ca = fs.readFileSync('/tls/server-cert.pem')
const key = fs.readFileSync('/tls/server-key.pem')

https.createServer({ cert: ca, key }, (req, res) => {
  const options = { hostname: '127.0.0.1', port: 8080, path: req.url, method: req.method, headers: req.headers }
  const proxy = http.request(options, (upstream) => {
    res.writeHead(upstream.statusCode, upstream.headers)
    upstream.pipe(res)
  })
  proxy.on('error', (err) => { res.writeHead(502); res.end(String(err)) })
  req.pipe(proxy)
}).listen(8443, '0.0.0.0', () => console.log('https proxy on 8443'))
