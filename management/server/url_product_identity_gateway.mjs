import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { classificationRequestOptions } from './url_classification_gateway.mjs'

const identitySkillSHA256 = '6e66369340b9c8c207f32c403547caed50527aab1859debaeed2ecec538f8050'
const identityKeys = new Set([
  'schema_version', 'product_name', 'product_type', 'ai_role', 'confidence', 'confidence_basis', 'evidence_summary',
  'final_url', 'content_language', 'content_truncated', 'evidence_content_sha256', 'extraction_version',
  'skill_id', 'skill_version', 'model_version',
])
const productTypes = new Set(['ai_assistant', 'ai_platform', 'developer_platform', 'search_portal', 'finance_platform', 'news_media', 'web_infrastructure', 'business_productivity', 'other', 'unknown'])
const aiRoles = new Set(['core_product', 'integrated_feature', 'mentioned_only', 'none', 'unknown'])
const invalid = (code = 'identity_schema') => Object.assign(new Error('invalid product identity'), { code })

function normalizeIdentityResult(value, input) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value
  const result = { ...value }
  if (result.evidence_summary === undefined) result.evidence_summary = []
  if (typeof result.evidence_summary === 'string') result.evidence_summary = [result.evidence_summary]
  if (result.ai_role === 'core_functionality') result.ai_role = 'core_product'
  if (typeof result.content_language === 'string') {
    const evidenceLanguage = String(input.language || '').slice(0, 16)
    const modelLanguage = result.content_language.slice(0, 16)
    if (!evidenceLanguage) result.content_language = ''
    else if (modelLanguage && evidenceLanguage.toLowerCase().split('-')[0] === modelLanguage.toLowerCase().split('-')[0]) result.content_language = evidenceLanguage
  }
  return result
}

export function validateProductIdentity(value, input, model) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some((key) => !identityKeys.has(key))) throw invalid()
  if (value.schema_version !== 'themis.url_product_identity.v1') throw invalid()
  if (typeof value.product_name !== 'string' || value.product_name.length > 128 || /[\x00\r\n]/.test(value.product_name)) throw invalid()
  if (!productTypes.has(value.product_type) || !aiRoles.has(value.ai_role)) throw invalid()
  if (typeof value.confidence !== 'number' || value.confidence < 0 || value.confidence > 1 || value.confidence_basis !== 'model_reported_unvalidated') throw invalid()
  if (!Array.isArray(value.evidence_summary) || value.evidence_summary.length > 4 || value.evidence_summary.some((item) => typeof item !== 'string' || item.length > 160)) throw invalid()
  if (value.final_url !== input.final_url || value.content_language !== String(input.language || '').slice(0, 16)) throw invalid()
  if (value.content_truncated !== (input.truncated === true) || value.evidence_content_sha256 !== input.evidence_content_sha256) throw invalid()
  if (value.extraction_version !== input.extraction_version) throw invalid()
  if (value.skill_id !== 'url.product_identity' || value.skill_version !== 'v1' || value.model_version !== model) throw invalid()
  return value
}

function boundedEvidence(input) {
  const text = String(input.text || '')
  if (input.fetch_status !== 'success' || text.length > 2048 || !/^[a-f0-9]{64}$/.test(String(input.evidence_content_sha256 || ''))) throw invalid()
  return {
    host: input.host, final_url: input.final_url, fetch_status: input.fetch_status, title: String(input.title || '').slice(0, 512),
    language: String(input.language || '').slice(0, 16), text, truncated: input.truncated === true,
    evidence_content_sha256: input.evidence_content_sha256, extraction_version: input.extraction_version,
  }
}

function identityResponseFormat(input, model) {
  return {
    type: 'json_schema',
    json_schema: {
      name: 'themis_url_product_identity', strict: true,
      schema: {
        type: 'object', additionalProperties: false, required: [...identityKeys],
        properties: {
          schema_version: { const: 'themis.url_product_identity.v1' },
          product_name: { type: 'string', maxLength: 128 },
          product_type: { enum: [...productTypes] }, ai_role: { enum: [...aiRoles] },
          confidence: { type: 'number', minimum: 0, maximum: 1 },
          confidence_basis: { const: 'model_reported_unvalidated' },
          evidence_summary: { type: 'array', maxItems: 4, items: { type: 'string', maxLength: 160 } },
          final_url: { const: input.final_url },
          content_language: { const: String(input.language || '').slice(0, 16) },
          content_truncated: { const: input.truncated === true },
          evidence_content_sha256: { const: input.evidence_content_sha256 },
          extraction_version: { const: input.extraction_version },
          skill_id: { const: 'url.product_identity' }, skill_version: { const: 'v1' },
          model_version: { const: model },
        },
      },
    },
  }
}

async function boundedIdentityResponse(response) {
  try {
    if (!response.body?.getReader) {
      const text = await response.text()
      if (text.length > 65536) throw new Error('identity model unavailable')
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
        if (total > 65536) {
          await reader.cancel()
          throw new Error('identity model unavailable')
        }
        chunks.push(value)
      }
    } finally { reader.releaseLock() }
    const merged = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength }
    return new TextDecoder().decode(merged)
  } catch { throw new Error('identity model unavailable') }
}

function boundedInteger(env, name, fallback, minimum, maximum) {
  const raw = env[name]
  if (raw === undefined || raw === '') return fallback
  if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) throw new Error(`${name} must be an integer`)
  const value = Number(raw)
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new Error(`${name} is out of range`)
  return value
}

export async function identifyURLProduct(input, env = process.env, { fetchImpl = fetch } = {}) {
  const endpoint = new URL(env.THEMIS_URL_CLASSIFICATION_MODEL_URL)
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(endpoint.hostname)
  if (endpoint.protocol !== 'https:' && !(endpoint.protocol === 'http:' && loopback)) throw new Error('identity model requires HTTPS outside loopback')
  const token = env.THEMIS_URL_CLASSIFICATION_MODEL_TOKEN || ''
  const model = env.THEMIS_URL_CLASSIFICATION_MODEL || ''
  if (token.length < 16 || token.length > 256 || !model) throw new Error('identity model is not configured')
  const skill = await readFile(env.THEMIS_URL_IDENTITY_SKILL_FILE || '/skills/url.product-identity.v1/SKILL.md', 'utf8')
  if (createHash('sha256').update(skill).digest('hex') !== identitySkillSHA256) throw new Error('identity skill digest mismatch')
  const evidence = boundedEvidence(input)
  const timeoutMs = classificationRequestOptions(env).timeoutMs
  const maxTokens = boundedInteger(env, 'THEMIS_URL_IDENTITY_MODEL_MAX_TOKENS', 384, 64, 384)
  const response = await fetchImpl(new URL('/v1/chat/completions', endpoint), {
    method: 'POST', signal: AbortSignal.timeout(timeoutMs),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      model, temperature: 0, max_tokens: maxTokens, response_format: identityResponseFormat(input, model),
      messages: [{ role: 'system', content: skill }, { role: 'user', content: JSON.stringify({ host: input.host, model_version: model, evidence }) }],
    }),
  })
  const text = await boundedIdentityResponse(response)
  if (!response.ok) throw new Error('identity model unavailable')
  let envelope
  try { envelope = JSON.parse(text) } catch { throw Object.assign(new Error('identity model returned invalid JSON'), { code: 'identity_envelope_json' }) }
  const content = envelope?.choices?.[0]?.message?.content
  if (typeof content !== 'string' || content.length > 32768) throw invalid()
  let result
  try { result = JSON.parse(content) } catch { throw invalid('identity_json') }
  return validateProductIdentity(normalizeIdentityResult(result, input), input, model)
}
