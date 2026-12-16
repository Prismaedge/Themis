import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('identity HTTP routes persist CRUD configured applications and policy references', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-identity-routes-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const port = 23000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'identity-routes-test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let diagnostics = ''
  child.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let ready = false
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { ready = true; break } } catch { /* starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(ready, `Management did not start: ${diagnostics}`)
  const request = async (method, route, input) => {
    const response = await fetch(`${base}${route}`, { method, headers: { Authorization: 'Bearer identity-routes-test', 'Content-Type': 'application/json' }, body: input === undefined ? undefined : JSON.stringify(input) })
    return { status: response.status, body: await response.json() }
  }
  const analyst = await request('POST', '/api/identity/users', { name: 'HTTP Analyst', subject: 'DOMAIN\\http-analyst', email: 'analyst@example.com', enabled: true })
  assert.equal(analyst.status, 201)
  assert.equal((await request('POST', '/api/identity/users', { name: 'Other', subject: 'domain\\HTTP-ANALYST' })).status, 400)
  const group = await request('POST', '/api/identity/groups', { name: 'HTTP Reviewers', member_ids: [analyst.body.id] })
  assert.equal(group.status, 201)
  const app = await request('POST', '/api/identity/managed-applications', { name: 'HTTP Private AI', type: 'custom', main_url: 'https://ai.example.com/', related_urls: ['https://ai-eu.example.com/'] })
  assert.equal(app.status, 201)
  const config = await request('PATCH', '/api/managed-applications/config/gemini', { organization_identifiers: ['example.com', 'tenant-123'] })
  assert.equal(config.status, 200)
  assert.deepEqual(config.body.organization_identifiers, ['example.com', 'tenant-123'])
  const policy = await request('POST', '/api/channel-policies', { name: 'HTTP identity rule', channel: 'browser_prompt', action: 'audit', enabled: true, endpoint_group_ids: [group.body.id], managed_application_ids: [app.body.id] })
  assert.equal(policy.status, 201)
  assert.equal((await request('DELETE', `/api/identity/groups/${group.body.id}`)).status, 400)
  assert.equal((await request('DELETE', `/api/identity/managed-applications/${app.body.id}`)).status, 400)
  assert.equal((await request('DELETE', `/api/identity/users/${analyst.body.id}`)).status, 400)
  const stored = JSON.parse(await readFile(path.join(dataDir, 'store.json'), 'utf8'))
  assert.equal(stored.identity_users[0].subject, 'DOMAIN\\http-analyst')
  assert.equal(stored.managed_application_configs.gemini.length, 2)
  assert.equal((await request('PATCH', `/api/channel-policies/${policy.body.id}`, { endpoint_group_ids: [], managed_application_ids: [] })).status, 200)
  assert.equal((await request('DELETE', `/api/identity/groups/${group.body.id}`)).status, 200)
  assert.equal((await request('DELETE', `/api/identity/managed-applications/${app.body.id}`)).status, 200)
  assert.equal((await request('DELETE', `/api/identity/users/${analyst.body.id}`)).status, 200)
  const identity = await request('GET', '/api/identity')
  assert.equal(identity.status, 200)
  assert.deepEqual(identity.body.users, [])
  assert.deepEqual(identity.body.groups, [])
  assert.equal(identity.body.managed_applications.some((item) => item.id === app.body.id), false)
})
