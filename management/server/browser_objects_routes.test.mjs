import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('browser object HTTP routes persist and enforce policy references', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-objects-routes-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const port = 21000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'object-routes-test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt++) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, `Management did not start: ${diagnostics}`)
  const request = async (method, route, input) => {
    const response = await fetch(`${base}${route}`, { method, headers: { Authorization: 'Bearer object-routes-test', 'Content-Type': 'application/json' }, body: input === undefined ? undefined : JSON.stringify(input) })
    return { status: response.status, body: await response.json() }
  }
  const asset = await request('POST', '/api/browser-objects/internal-assets', { name: 'HTTP asset', entries: ['example.com'], include_subdomains: true })
  assert.equal(asset.status, 201)
  const profile = await request('POST', '/api/browser-objects/file-profiles', { name: 'HTTP profile', file_extensions: ['.pdf'], unsupported_files: 'block' })
  assert.equal(profile.status, 201)
  const dataType = await request('POST', '/api/browser-objects/data-types', { name: 'HTTP data group', category: 'PII', match_categories: ['pii'] })
  assert.equal(dataType.status, 201)
  const policy = await request('POST', '/api/channel-policies', { name: 'HTTP referenced rule', channel: 'web_access', action: 'block', enabled: true, activity_actions: ['connect'], internal_asset_ids: [asset.body.id] })
  assert.equal(policy.status, 201)
  const rejected = await request('DELETE', `/api/browser-objects/internal-assets/${asset.body.id}`)
  assert.equal(rejected.status, 400)
  assert.match(rejected.body.error, /used by/)
  assert.equal((await request('PATCH', `/api/channel-policies/${policy.body.id}`, { internal_asset_ids: [] })).status, 200)
  assert.equal((await request('DELETE', `/api/browser-objects/internal-assets/${asset.body.id}`)).status, 200)
  const objects = await request('GET', '/api/browser-objects')
  assert.equal(objects.status, 200)
  assert.deepEqual(objects.body.internal_assets, [])
  assert.equal(objects.body.file_profiles.length, 1)
  assert.ok(objects.body.data_types.some((item) => item.id === dataType.body.id))
})
