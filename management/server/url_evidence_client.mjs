import { normalizeEvidenceHTMLLimit } from './url_evidence_limits.mjs'

const evidenceKeys = new Set(['final_url', 'fetch_status', 'title', 'language', 'text', 'truncated', 'evidence_content_sha256', 'extraction_version'])
const serviceErrors = new Set(['blocked_destination', 'timeout', 'too_large', 'unsupported_content', 'fetch_failed', 'fetch_forbidden', 'certificate_failed', 'admin_disabled'])

function configuration(env) {
  const endpoint = new URL(env.THEMIS_URL_EVIDENCE_URL)
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(endpoint.hostname)
  const token = env.THEMIS_URL_EVIDENCE_TOKEN || ''
  if (endpoint.username || endpoint.password || endpoint.protocol !== 'https:' && !(endpoint.protocol === 'http:' && loopback)) throw new Error('evidence service requires HTTPS outside loopback')
  if (token.length < 16 || token.length > 256) throw new Error('evidence service is not configured')
  return { endpoint, token }
}

async function boundedText(response, maximum) {
  if (!response.body?.getReader) {
    const text = await response.text()
    if (text.length > maximum) throw new Error('evidence service response exceeded its bound')
    return text
  }
  const reader = response.body.getReader()
  const chunks = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > maximum) {
        await reader.cancel()
        throw new Error('evidence service response exceeded its bound')
      }
      chunks.push(value)
    }
  } finally { reader.releaseLock() }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength }
  return new TextDecoder().decode(merged)
}

function validateEvidence(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some((key) => !evidenceKeys.has(key))) throw new Error('invalid evidence response')
  if (Object.keys(value).length !== evidenceKeys.size - (Object.hasOwn(value, 'text') ? 0 : 1)) throw new Error('invalid evidence response')
  value = { ...value, text: value.text || '' }
  if (value.fetch_status !== 'success' || typeof value.title !== 'string' || value.title.length > 512) throw new Error('invalid evidence response')
  if (typeof value.language !== 'string' || value.language.length > 16 || typeof value.text !== 'string' || value.text.length > 65536 || typeof value.truncated !== 'boolean') throw new Error('invalid evidence response')
  if (!/^[a-f0-9]{64}$/.test(value.evidence_content_sha256) || value.extraction_version !== 'static-html-v1') throw new Error('invalid evidence response')
  const finalURL = new URL(value.final_url)
  if (finalURL.username || finalURL.password || !['http:', 'https:'].includes(finalURL.protocol) || value.final_url.length > 2048) throw new Error('invalid evidence response')
  return value
}

export async function fetchURLEvidence(host, env = process.env, fetchImpl = fetch, maxHTMLBytes) {
  const { endpoint, token } = configuration(env)
  const maximum = normalizeEvidenceHTMLLimit(maxHTMLBytes)
  let response
  try {
    response = await fetchImpl(new URL('/v1/evidence', endpoint), {
      method: 'POST', signal: AbortSignal.timeout(15000),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ url: `https://${host}/`, max_html_bytes: maximum }),
    })
  } catch (error) {
    throw Object.assign(new Error('URL evidence request failed'), { code: error?.name === 'TimeoutError' ? 'timeout' : 'fetch_failed' })
  }
  let payload
  try { payload = JSON.parse(await boundedText(response, 80000)) }
  catch { throw Object.assign(new Error('invalid evidence response'), { code: response.ok ? 'invalid_response' : 'fetch_failed' }) }
  if (!response.ok) {
    const code = serviceErrors.has(payload?.error) ? payload.error : response.status === 504 ? 'timeout' : 'fetch_failed'
    throw Object.assign(new Error('URL evidence request failed'), { code })
  }
  try { return validateEvidence(payload) }
  catch { throw Object.assign(new Error('invalid evidence response'), { code: 'invalid_response' }) }
}

export async function urlEvidenceHealth(env = process.env, fetchImpl = fetch) {
  if (!env.THEMIS_URL_EVIDENCE_URL) return { enabled: false, status: 'disabled' }
  try {
    const { endpoint, token } = configuration(env)
    const response = await fetchImpl(new URL('/health', endpoint), {
      signal: AbortSignal.timeout(3000), headers: { Accept: 'application/json', Authorization: `Bearer ${token}` },
    })
    const payload = JSON.parse(await boundedText(response, 2048))
    if (!response.ok || payload?.status !== 'ok' || payload?.service !== 'themis-url-evidence') throw new Error('unhealthy')
    return { enabled: true, status: 'ready' }
  } catch { return { enabled: true, status: 'unavailable' } }
}
