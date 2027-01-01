import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import catalog from './url_category_catalog.json' with { type: 'json' }

const taxonomyVersion = 'tax-v1'
const skillSHA256 = 'b705daa9ea2500cd45720ab44636071fe15f7214959a74254e4f111de1d191d2'
const categories = new Set(catalog.map((item) => item.id).filter((id) => !['unknown', 'uncategorized'].includes(id)))
const fetchStatuses = new Set(['success', 'blocked_destination', 'timeout', 'too_large', 'unsupported_content', 'fetch_failed', 'fetch_forbidden', 'certificate_failed', 'admin_disabled'])
const resultKeys = new Set([
  'schema_version', 'categories', 'primary_category', 'decision', 'confidence', 'confidence_basis', 'analysis_mode', 'fetch_status',
  'final_url', 'content_language', 'content_truncated', 'evidence_content_sha256', 'extraction_version', 'evidence_summary',
  'taxonomy_version', 'skill_id', 'skill_version', 'model_version', 'adapter_version',
])
const invalid = (code = 'classification_schema') => Object.assign(new Error('invalid classification response'), { code })

function normalizeClassificationResult(value, input) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value
  const result = { ...value }
  if (result.evidence_summary === undefined) result.evidence_summary = []
  if (typeof result.content_language === 'string') {
    const evidenceLanguage = String(input.language || '').slice(0, 16)
    const modelLanguage = result.content_language.slice(0, 16)
    if (!evidenceLanguage) result.content_language = ''
    else if (modelLanguage && evidenceLanguage.toLowerCase().split('-')[0] === modelLanguage.toLowerCase().split('-')[0]) result.content_language = evidenceLanguage
  }
  return result
}

function boundedEvidence(input) {
  const allowedCatalog = catalog.filter((item) => !input.product_identity || input.product_identity.ai_role === 'core_product' || item.id !== 'ai_tools')
  return {
    host: input.host, final_url: input.final_url, fetch_status: input.fetch_status, title: String(input.title || '').slice(0, 512),
    language: String(input.language || '').slice(0, 16), text: String(input.text || '').slice(0, 65536), truncated: input.truncated === true,
    evidence_content_sha256: input.evidence_content_sha256, extraction_version: input.extraction_version,
    taxonomy_version: taxonomyVersion, allowed_categories: allowedCatalog.map((item) => ({ id: item.id, description: item.description })),
  }
}

export function validateClassificationResult(value, input, model, skillVersion = 'v1') {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some((key) => !resultKeys.has(key))) throw invalid()
  if (value.schema_version !== 1 || !Array.isArray(value.categories) || value.categories.length > 2 || new Set(value.categories).size !== value.categories.length) throw invalid()
  if (value.categories.some((category) => typeof category !== 'string' || !categories.has(category))) throw invalid()
  if (!['suggest', 'abstain'].includes(value.decision) || typeof value.confidence !== 'number' || value.confidence < 0 || value.confidence > 1) throw invalid()
  if (value.confidence_basis !== 'model_reported_unvalidated' || !['webpage_content', 'metadata_only'].includes(value.analysis_mode) || !fetchStatuses.has(value.fetch_status)) throw invalid()
  if (value.decision === 'suggest' && (!value.categories.length || !value.categories.includes(value.primary_category))) throw invalid()
  if (value.decision === 'abstain' && (value.categories.length || value.primary_category !== '' || value.confidence > 0.25)) throw invalid()
  if (value.analysis_mode === 'webpage_content' && (value.fetch_status !== 'success' || input.fetch_status !== 'success' || !input.text)) throw invalid()
  if (value.analysis_mode === 'metadata_only' && value.fetch_status === 'success' && input.fetch_status !== 'success') throw invalid()
  if (value.final_url !== input.final_url || value.content_language !== String(input.language || '').slice(0, 16)) throw invalid()
  if (value.content_truncated !== (input.truncated === true) || value.evidence_content_sha256 !== input.evidence_content_sha256) throw invalid()
  if (value.extraction_version !== input.extraction_version || !Array.isArray(value.evidence_summary) || value.evidence_summary.length > 8) throw invalid()
  if (value.evidence_summary.some((item) => typeof item !== 'string' || item.length > 256)) throw invalid()
  if (value.taxonomy_version !== taxonomyVersion || value.skill_id !== 'url.classification' || value.skill_version !== skillVersion || typeof model !== 'string' || !model || model.length > 128 || value.model_version !== model) throw invalid()
  if (typeof value.adapter_version !== 'string' || value.adapter_version.length > 64) throw invalid()
  return value
}

function classificationResponseFormat(evidence, input, model, skillVersion) {
  const allowed = evidence.allowed_categories.map((item) => item.id).filter((id) => categories.has(id))
  return {
    type: 'json_schema',
    json_schema: {
      name: 'themis_url_classification', strict: true,
      schema: {
        type: 'object', additionalProperties: false, required: [...resultKeys],
        properties: {
          schema_version: { const: 1 },
          categories: { type: 'array', maxItems: 2, items: { enum: allowed } },
          primary_category: { enum: [...allowed, ''] }, decision: { enum: ['suggest', 'abstain'] },
          confidence: { type: 'number', minimum: 0, maximum: 1 },
          confidence_basis: { const: 'model_reported_unvalidated' },
          analysis_mode: { enum: ['webpage_content', 'metadata_only'] }, fetch_status: { enum: [...fetchStatuses] },
          final_url: { const: input.final_url },
          content_language: { const: String(input.language || '').slice(0, 16) },
          content_truncated: { const: input.truncated === true },
          evidence_content_sha256: { const: input.evidence_content_sha256 },
          extraction_version: { const: input.extraction_version },
          evidence_summary: { type: 'array', maxItems: 8, items: { type: 'string', maxLength: 256 } },
          taxonomy_version: { const: taxonomyVersion }, skill_id: { const: 'url.classification' },
          skill_version: { const: skillVersion }, model_version: { const: model },
          adapter_version: { type: 'string', maxLength: 64 },
        },
      },
    },
  }
}

async function boundedModelResponse(response) {
  try {
    if (!response.body?.getReader) {
      const text = await response.text()
      if (text.length > 65536) throw new Error('classification model unavailable')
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
          throw new Error('classification model unavailable')
        }
        chunks.push(value)
      }
    } finally { reader.releaseLock() }
    const merged = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength }
    return new TextDecoder().decode(merged)
  } catch { throw new Error('classification model unavailable') }
}

function boundedInteger(env, name, fallback, minimum, maximum) {
  const raw = env[name]
  if (raw === undefined || raw === '') return fallback
  if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) throw new Error(`${name} must be an integer`)
  const value = Number(raw)
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new Error(`${name} is out of range`)
  return value
}

export function classificationRequestOptions(env = process.env) {
  return {
    timeoutMs: boundedInteger(env, 'THEMIS_URL_CLASSIFICATION_MODEL_TIMEOUT_MS', 30000, 1000, 300000),
    maxTokens: boundedInteger(env, 'THEMIS_URL_CLASSIFICATION_MODEL_MAX_TOKENS', 512, 64, 1024),
  }
}

export async function classifyURLEvidence(input, env = process.env, { fetchImpl = fetch } = {}) {
  const requestOptions = classificationRequestOptions(env)
  const endpoint = new URL(env.THEMIS_URL_CLASSIFICATION_MODEL_URL)
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(endpoint.hostname)
  if (endpoint.protocol !== 'https:' && !(endpoint.protocol === 'http:' && loopback)) throw new Error('classification model requires HTTPS outside loopback')
  const token = env.THEMIS_URL_CLASSIFICATION_MODEL_TOKEN || ''
  const model = env.THEMIS_URL_CLASSIFICATION_MODEL || ''
  const skillVersion = env.THEMIS_URL_CLASSIFICATION_SKILL_VERSION || 'v1'
  const expectedSkillSHA256 = env.THEMIS_URL_CLASSIFICATION_SKILL_SHA256 || skillSHA256
  if (token.length < 16 || token.length > 256 || !model) throw new Error('classification model is not configured')
  const skill = await readFile(env.THEMIS_URL_CLASSIFICATION_SKILL_FILE || '/skills/url.classification.v1/SKILL.md', 'utf8')
  if (createHash('sha256').update(skill).digest('hex') !== expectedSkillSHA256) throw new Error('classification skill digest mismatch')
  const evidence = boundedEvidence(input)
  const response = await fetchImpl(new URL('/v1/chat/completions', endpoint), {
    method: 'POST', signal: AbortSignal.timeout(requestOptions.timeoutMs),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      model, temperature: 0, max_tokens: requestOptions.maxTokens, response_format: classificationResponseFormat(evidence, input, model, skillVersion),
      messages: [{ role: 'system', content: skill }, { role: 'user', content: JSON.stringify({ host: input.host, model_version: model, evidence, ...(input.product_identity ? { product_identity: input.product_identity } : {}) }) }],
    }),
  })
  const text = await boundedModelResponse(response)
  if (!response.ok) throw new Error('classification model unavailable')
  let envelope
  try { envelope = JSON.parse(text) } catch { throw Object.assign(new Error('classification model returned invalid JSON'), { code: 'classification_envelope_json' }) }
  const content = envelope?.choices?.[0]?.message?.content
  if (typeof content !== 'string' || content.length > 32768) throw invalid()
  let result
  try { result = JSON.parse(content) } catch { throw invalid('classification_json') }
  return validateClassificationResult(normalizeClassificationResult(result, input), input, model, skillVersion)
}
