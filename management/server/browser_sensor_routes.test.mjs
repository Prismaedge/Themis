import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('only browser package files are public', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-routes-data-'))
  const sourceDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-routes-source-'))
  const downloadDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-routes-downloads-'))
  await mkdir(path.join(sourceDir, 'dist'), { recursive: true })
  await writeFile(path.join(sourceDir, 'manifest.json'), JSON.stringify({ manifest_version: 3, name: 'Synthetic Themis package test', version: '0.1.0' }))
  for (const name of ['service-worker.js', 'content.js', 'pdf.worker.mjs']) await writeFile(path.join(sourceDir, 'dist', name), '// synthetic package fixture\n')
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  await writeFile(path.join(downloadDir, 'agent-update-private.pem'), 'synthetic non-production fixture')
  await mkdir(path.join(downloadDir, 'agent'), { recursive: true })
  await writeFile(path.join(downloadDir, 'agent', 'themis-agent.exe'), 'synthetic nested agent download')
  const port = 20000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: {
      ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_BROWSER_SENSOR_SOURCE_DIR: sourceDir,
      THEMIS_BROWSER_SENSOR_CODEBASE: `${base}/browser-sensor/themis-browser-sensor.crx`,
      THEMIS_DOWNLOAD_DIR: downloadDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1',
      THEMIS_MANAGEMENT_TOKEN: 'browser-routes-test',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => {
    child.kill()
    await Promise.all([dataDir, sourceDir, downloadDir].map((item) => rm(item, { recursive: true, force: true })))
  })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* server is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, `Management did not start: ${diagnostics}`)
  const manifest = await fetch(`${base}/browser-sensor/manifest.xml`)
  assert.equal(manifest.status, 200)
  assert.match(manifest.headers.get('content-type') || '', /^application\/xml$/)
  assert.equal(manifest.headers.get('cache-control'), 'no-store')
  const packageResponse = await fetch(`${base}/browser-sensor/themis-browser-sensor.crx`)
  assert.equal(packageResponse.status, 200)
  assert.equal(packageResponse.headers.get('content-type'), 'application/x-chrome-extension')
  assert.equal(packageResponse.headers.get('x-content-type-options'), 'nosniff')
  assert.equal((await packageResponse.arrayBuffer()).byteLength > 0, true)
  const installPage = await fetch(`${base}/browser-sensor/install.html`)
  assert.equal(installPage.status, 401)
  const other = await fetch(`${base}/downloads/agent-update-private.pem`)
  assert.equal(other.status, 401)
  const nestedDownload = await fetch(`${base}/downloads/agent/themis-agent.exe`, { headers: { Authorization: 'Bearer browser-routes-test' } })
  assert.equal(nestedDownload.status, 200)
  assert.equal(await nestedDownload.text(), 'synthetic nested agent download')
  const traversal = await fetch(`${base}/downloads/..%2Fagent-update-private.pem`, { headers: { Authorization: 'Bearer browser-routes-test' } })
  assert.equal(traversal.status, 403)
  const metadata = await fetch(`${base}/api/browser-sensor/metadata`, { headers: { Authorization: 'Bearer browser-routes-test' } })
  assert.equal(metadata.status, 200)
  const value = await metadata.json()
  assert.match(value.id, /^[a-p]{32}$/)
  assert.equal(Object.hasOwn(value, 'privateKey'), false)
  assert.equal(Object.hasOwn(value, 'crxPath'), false)
})
