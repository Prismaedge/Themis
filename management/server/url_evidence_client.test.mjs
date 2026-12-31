import test from 'node:test'
import assert from 'node:assert/strict'
import { fetchURLEvidence, urlEvidenceHealth } from './url_evidence_client.mjs'

const env = () => ({
  THEMIS_URL_EVIDENCE_URL: 'http://127.0.0.1:8791',
  THEMIS_URL_EVIDENCE_TOKEN: '0123456789abcdef',
})
const evidence = () => ({
  final_url: 'https://public.example/', fetch_status: 'success', title: 'Synthetic fixture', language: 'en',
  text: 'Synthetic visible text.', truncated: false, evidence_content_sha256: 'a'.repeat(64), extraction_version: 'static-html-v1',
})

test('evidence client sends host-only authenticated requests and validates the closed response', async () => {
  let request
  const result = await fetchURLEvidence('public.example', env(), async (url, options) => {
    request = { url: String(url), options }
    return new Response(JSON.stringify(evidence()), { status: 200 })
  })
  assert.equal(request.url, 'http://127.0.0.1:8791/v1/evidence')
  assert.equal(request.options.headers.Authorization, 'Bearer 0123456789abcdef')
  assert.deepEqual(JSON.parse(request.options.body), { url: 'https://public.example/', max_html_bytes: 1048576 })
  let raisedBody
  await fetchURLEvidence('public.example', env(), async (_url, options) => {
    raisedBody = JSON.parse(options.body)
    return new Response(JSON.stringify(evidence()), { status: 200 })
  }, 2097152)
  assert.equal(raisedBody.max_html_bytes, 2097152)
  assert.equal(result.text, 'Synthetic visible text.')
  const invalid = { ...evidence(), unsafe: 'raw HTML must not cross this boundary' }
  await assert.rejects(() => fetchURLEvidence('public.example', env(), async () => new Response(JSON.stringify(invalid), { status: 200 })), /invalid evidence response/)
})

test('successful empty static pages retain metadata-only evidence without requiring text', async () => {
  const page = evidence()
  delete page.text
  const result = await fetchURLEvidence('empty.example', env(), async () => new Response(JSON.stringify(page), { status: 200 }))
  assert.equal(result.text, '')
})

test('evidence client maps bounded service errors without returning response bodies', async () => {
  await assert.rejects(
    () => fetchURLEvidence('public.example', env(), async () => new Response(JSON.stringify({ error: 'blocked_destination', secret: 'must not escape' }), { status: 400 })),
    (error) => error.code === 'blocked_destination' && !error.message.includes('must not escape'),
  )
  await assert.rejects(
    () => fetchURLEvidence('public.example', env(), async () => new Response(JSON.stringify({ error: 'fetch_forbidden', secret: 'must not escape' }), { status: 403 })),
    (error) => error.code === 'fetch_forbidden' && !error.message.includes('must not escape'),
  )
})

test('health reports disabled, unavailable, and ready without credentials', async () => {
  assert.deepEqual(await urlEvidenceHealth({}, fetch), { enabled: false, status: 'disabled' })
  assert.deepEqual(await urlEvidenceHealth(env(), async () => { throw new Error('offline') }), { enabled: true, status: 'unavailable' })
  assert.deepEqual(await urlEvidenceHealth(env(), async () => new Response(JSON.stringify({ status: 'ok', service: 'themis-url-evidence' }), { status: 200 })), { enabled: true, status: 'ready' })
})
