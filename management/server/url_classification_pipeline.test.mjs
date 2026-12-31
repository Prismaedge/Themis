import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { canonicalSICRequest } from './sic.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const host = 'www.example.co.uk'
const visibleText = 'Synthetic business software fixture.'

async function listen(handler) {
  const server = http.createServer(handler)
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return { server, url: `http://127.0.0.1:${server.address().port}`, close: () => {
    server.closeAllConnections()
    return new Promise((resolve) => server.close(resolve))
  } }
}

async function readJSON(request) {
  let body = ''
  for await (const chunk of request) body += chunk
  return JSON.parse(body)
}

function send(response, status, value) {
  response.writeHead(status, { 'Content-Type': 'application/json' })
  response.end(JSON.stringify(value))
}

function verdict(categories = ['unknown']) {
  return { provider: 'test-provider', provider_version: 'v1', categories, confidence: 0, expires_at: new Date(Date.now() + 60000).toISOString() }
}

function modelResult() {
  return {
    schema_version: 1, categories: ['business'], primary_category: 'business', decision: 'suggest', confidence: 0.8,
    confidence_basis: 'model_reported_unvalidated', analysis_mode: 'webpage_content', fetch_status: 'success',
    final_url: `https://${host}/`, content_language: 'en', content_truncated: false,
    evidence_content_sha256: createHash('sha256').update(visibleText).digest('hex'), extraction_version: 'static-html-v1',
    evidence_summary: ['Synthetic business fixture'], taxonomy_version: 'tax-v1', skill_id: 'url.classification', skill_version: 'v1',
    model_version: 'qwen-test', adapter_version: '',
  }
}

test('disabled collection is inert and the enabled synthetic pipeline remains review-governed through revocation', async (t) => {
  let reviewed = { revision: 0, entries: [] }
  let evidenceCalls = 0
  let modelCalls = 0
  let releaseEvidence, releaseModel
  const evidenceGate = new Promise((resolve) => { releaseEvidence = resolve })
  const modelGate = new Promise((resolve) => { releaseModel = resolve })
  const provider = await listen(async (request, response) => {
    if (request.url === '/v1/verdict' && request.method === 'POST') {
      const input = await readJSON(request)
      const entry = reviewed.entries.find((item) => item.host === new URL(input.url).hostname)
      send(response, 200, verdict(entry?.categories || ['unknown'])); return
    }
    if (request.url === '/v1/reviewed' && request.method === 'PUT') {
      reviewed = await readJSON(request)
      send(response, 200, { revision: reviewed.revision, entry_count: reviewed.entries.length, provider_version: 'v1' }); return
    }
    send(response, 404, { error: 'not found' })
  })
  const evidence = await listen(async (request, response) => {
    if (request.url === '/health') { send(response, 200, { status: 'ok', service: 'themis-url-evidence' }); return }
    if (request.url !== '/v1/evidence' || request.headers.authorization !== 'Bearer evidence-test-token') { send(response, 401, { error: 'unauthorized' }); return }
    const input = await readJSON(request)
    assert.deepEqual(input, { url: `https://${host}/`, max_html_bytes: 2097152 })
    evidenceCalls += 1
    await evidenceGate
    send(response, 200, {
      final_url: `https://${host}/`, fetch_status: 'success', title: 'Synthetic fixture', language: 'en', text: visibleText,
      truncated: false, evidence_content_sha256: createHash('sha256').update(visibleText).digest('hex'), extraction_version: 'static-html-v1',
    })
  })
  const model = await listen(async (request, response) => {
    if (request.url !== '/v1/chat/completions' || request.headers.authorization !== 'Bearer model-test-token-123') { send(response, 401, { error: 'unauthorized' }); return }
    const input = await readJSON(request)
    assert.equal(input.model, 'qwen-test')
    assert.equal(input.temperature, 0)
    assert.equal(input.messages[1].content.includes(host), true)
    modelCalls += 1
    await modelGate
    send(response, 200, { choices: [{ message: { content: JSON.stringify(modelResult()) } }] })
  })
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-ai-pipeline-'))
  const adminToken = 'ai-pipeline-admin'
  const pair = generateKeyPairSync('ed25519')
  const endpointID = 'WIN11-AI-SYNTHETIC'
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({
    version: 1, events: [], policies: [], endpoints: [],
    sic_endpoints: [{ endpoint_id: endpointID, public_key_pem: pair.publicKey.export({ type: 'spki', format: 'pem' }), key_fingerprint: 'test', status: 'active' }],
    url_verdict_settings: { relay_enabled: true, provider_url: provider.url, cache_days: 30, allow_stale: false, evidence_max_html_bytes: 2097152 },
  }))
  const port = 24000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const environment = {
    ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_DATABASE_URL: '', THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1',
    THEMIS_MANAGEMENT_TOKEN: adminToken, THEMIS_REQUIRE_SIC: '1', THEMIS_URL_VERDICT_TOKEN: 'provider-test-token',
    THEMIS_URL_CLASSIFICATION_ENABLED: '0', THEMIS_URL_CLASSIFICATION_FETCH_ENABLED: '0',
    THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'WIN11-AI-SYNTHETIC',
    THEMIS_URL_EVIDENCE_URL: evidence.url, THEMIS_URL_EVIDENCE_TOKEN: 'evidence-test-token',
    THEMIS_URL_CLASSIFICATION_MODEL_URL: model.url, THEMIS_URL_CLASSIFICATION_MODEL_TOKEN: 'model-test-token-123', THEMIS_URL_CLASSIFICATION_MODEL: 'qwen-test',
    THEMIS_URL_CLASSIFICATION_SKILL_FILE: path.join(directory, '../../skills/url.classification.v1/SKILL.md'),
  }
  let child
  const start = async (enabled) => {
    const processHandle = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
      env: { ...environment, THEMIS_URL_CLASSIFICATION_ENABLED: enabled ? '1' : '0', THEMIS_URL_CLASSIFICATION_FETCH_ENABLED: enabled ? '1' : '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let diagnostics = ''
    processHandle.stderr.on('data', (chunk) => { diagnostics += chunk.toString() })
    for (let attempt = 0; attempt < 100; attempt++) {
      try { if ((await fetch(`${base}/api/health`)).ok) return processHandle } catch { /* starting */ }
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
    processHandle.kill()
    throw new Error(`Management did not start: ${diagnostics}`)
  }
  const stop = async () => {
    if (!child || child.exitCode !== null) return
    const exited = new Promise((resolve) => child.once('exit', resolve))
    child.kill()
    await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 2000))])
    if (child.exitCode === null) child.kill('SIGKILL')
  }
  t.after(async () => {
    releaseEvidence(); releaseModel(); await stop()
    await Promise.all([provider.close(), evidence.close(), model.close()])
    await rm(dataDir, { recursive: true, force: true })
  })
  const admin = { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' }
  const signedLookup = async (rawURL) => {
    const target = '/api/url-verdict/lookup'
    const body = Buffer.from(JSON.stringify({ url: rawURL }))
    const timestamp = String(Math.floor(Date.now() / 1000))
    const nonce = randomBytes(16).toString('base64url')
    const signature = sign(null, Buffer.from(canonicalSICRequest({ method: 'POST', target, timestamp, nonce, body })), pair.privateKey).toString('base64')
    const response = await fetch(base + target, {
      method: 'POST', body,
      headers: { 'Content-Type': 'application/json', 'x-themis-endpoint-id': endpointID, 'x-themis-timestamp': timestamp, 'x-themis-nonce': nonce, 'x-themis-signature': signature },
    })
    return { status: response.status, body: await response.json() }
  }
  const waitFor = async (predicate) => {
    for (let attempt = 0; attempt < 100; attempt++) {
      const value = await predicate()
      if (value) return value
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
    throw new Error('synthetic pipeline state did not converge')
  }

  child = await start(false)
  t.diagnostic('disabled Management started')
  assert.deepEqual((await signedLookup(`https://${host}/disabled`)).body.categories, ['unknown'])
  let candidates = await (await fetch(`${base}/api/url-classification/candidates`, { headers: admin })).json()
  assert.equal(candidates.entries.length, 0)
  await stop()

  child = await start(true)
  t.diagnostic('enabled Management started')
  const immediate = await signedLookup(`https://${host}/path?private=1`)
  assert.equal(immediate.status, 200)
  assert.deepEqual(immediate.body.categories, ['unknown'])
  await waitFor(async () => evidenceCalls === 1)
  t.diagnostic('synthetic evidence request started')
  let jobs = await (await fetch(`${base}/api/url-classification/jobs`, { headers: admin })).json()
  assert.equal(jobs.entries[0].state, 'fetching')
  releaseEvidence()
  await waitFor(async () => modelCalls === 1)
  t.diagnostic('synthetic model request started')
  jobs = await (await fetch(`${base}/api/url-classification/jobs`, { headers: admin })).json()
  assert.equal(jobs.entries[0].state, 'analyzing')
  assert.deepEqual((await signedLookup(`https://${host}/during-analysis`)).body.categories, ['unknown'])
  releaseModel()
  const suggested = await waitFor(async () => {
    const list = await (await fetch(`${base}/api/url-classification/jobs`, { headers: admin })).json()
    return list.suggestions.find((entry) => entry.status === 'suggested')
  })
  assert.equal(reviewed.revision, 0)
  assert.deepEqual((await signedLookup(`https://${host}/before-approval`)).body.categories, ['unknown'])
  const approved = await fetch(`${base}/api/url-classification/suggestions/${suggested.suggestion_id}`, {
    method: 'PATCH', headers: admin, body: JSON.stringify({ action: 'approve', corrected_categories: ['adult_content'], rationale: 'Human-reviewed synthetic fixture.' }),
  })
  assert.equal(approved.status, 200, await approved.text())
  assert.equal(reviewed.revision, 1)
  assert.deepEqual(reviewed.entries, [{ host, categories: ['adult_content'] }])
  assert.deepEqual((await signedLookup(`https://${host}/after-approval`)).body.categories, ['adult_content'])
  const reviewedList = await (await fetch(`${base}/api/reviewed-url-classifications`, { headers: admin })).json()
  const entry = reviewedList.entries[0]
  assert.equal(entry.source, 'approved_ai')
  assert.equal(entry.suggestion_id, suggested.suggestion_id)
  const revoked = await fetch(`${base}/api/reviewed-url-classifications/${entry.id}`, { method: 'PATCH', headers: admin, body: JSON.stringify({ action: 'revoke' }) })
  assert.equal(revoked.status, 200)
  assert.equal(reviewed.revision, 2)
  assert.deepEqual(reviewed.entries, [])
  assert.deepEqual((await signedLookup(`https://${host}/after-revocation`)).body.categories, ['unknown'])
  assert.equal(evidenceCalls, 1)
  assert.equal(modelCalls, 1)
  await stop()
  const persisted = await readFile(path.join(dataDir, 'store.json'), 'utf8')
  assert.equal(persisted.includes(visibleText), false)
  assert.equal(persisted.includes('private=1'), false)
  assert.equal(persisted.includes('messages'), false)
})
