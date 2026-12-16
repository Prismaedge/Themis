import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'
import { getPresidioSettings } from './presidio_settings.mjs'
import { defaultEntityMode } from './presidio_entities.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const schemaDirectory = path.resolve(directory, '../../schemas/observability/v1')
const maxResponseBytes = 1 << 20
const finalStatuses = new Set(['completed', 'partial', 'failed', 'cancelled'])
const severityValues = new Set(['info', 'low', 'medium', 'high', 'critical'])

function readSchema(name) {
  return JSON.parse(readFileSync(path.join(schemaDirectory, name), 'utf8'))
}

const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false })
addFormats(ajv)
const requestValidator = ajv.compile(readSchema('semantic-analysis-request.schema.json'))
const resultValidator = ajv.compile(readSchema('semantic-analysis-result.schema.json'))

function validationError(validator) {
  return (validator.errors || []).slice(0, 5).map((item) => `${item.instancePath || '/'} ${item.message}`).join('; ')
}

function httpError(message, statusCode = 400) {
  const error = new Error(message)
  error.statusCode = statusCode
  return error
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical)
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]))
  return value
}

function requestDigest(input) {
  return createHash('sha256').update(JSON.stringify(canonical(input))).digest('hex')
}

function loadKey(filename) {
  mkdirSync(path.dirname(filename), { recursive: true })
  if (!existsSync(filename)) {
    const record = { version: 1, key_base64: randomBytes(32).toString('base64') }
    try {
      writeFileSync(filename, JSON.stringify(record), { mode: 0o600, flag: 'wx' })
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
  }
  chmodSync(filename, 0o600)
  const record = JSON.parse(readFileSync(filename, 'utf8'))
  const key = Buffer.from(record.key_base64 || '', 'base64')
  if (record.version !== 1 || key.length !== 32) throw new Error('invalid semantic analysis encryption key')
  return { key, key_id: `semantic-kek-${createHash('sha256').update(key).digest('hex').slice(0, 16)}` }
}

function encryptContent(job, content, keyRecord) {
  const dek = randomBytes(32)
  const wrapIV = randomBytes(12)
  const contentIV = randomBytes(12)
  const aad = Buffer.from(`themis-semantic-content-v1\n${job.endpoint_id}\n${job.analysis_id}`)
  const wrap = createCipheriv('aes-256-gcm', keyRecord.key, wrapIV)
  wrap.setAAD(aad)
  const wrapped = Buffer.concat([wrap.update(dek), wrap.final()])
  const cipher = createCipheriv('aes-256-gcm', dek, contentIV)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(content), 'utf8'), cipher.final()])
  return {
    key_id: keyRecord.key_id,
    wrapped_dek: wrapped.toString('base64'), wrap_iv: wrapIV.toString('base64'), wrap_tag: wrap.getAuthTag().toString('base64'),
    content_iv: contentIV.toString('base64'), content_tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64'),
  }
}

function decryptContent(job, keyRecord) {
  const encrypted = job.encryption
  if (!encrypted || encrypted.key_id !== keyRecord.key_id) throw new Error('semantic analysis content is unavailable')
  const aad = Buffer.from(`themis-semantic-content-v1\n${job.endpoint_id}\n${job.analysis_id}`)
  const wrap = createDecipheriv('aes-256-gcm', keyRecord.key, Buffer.from(encrypted.wrap_iv, 'base64'))
  wrap.setAAD(aad)
  wrap.setAuthTag(Buffer.from(encrypted.wrap_tag, 'base64'))
  const dek = Buffer.concat([wrap.update(Buffer.from(encrypted.wrapped_dek, 'base64')), wrap.final()])
  const cipher = createDecipheriv('aes-256-gcm', dek, Buffer.from(encrypted.content_iv, 'base64'))
  cipher.setAAD(aad)
  cipher.setAuthTag(Buffer.from(encrypted.content_tag, 'base64'))
  return JSON.parse(Buffer.concat([cipher.update(Buffer.from(encrypted.ciphertext, 'base64')), cipher.final()]).toString('utf8'))
}

function publicJob(job) {
  return {
    analysis_id: job.analysis_id, endpoint_id: job.endpoint_id, provider: job.provider,
    status: job.status, attempts: job.attempts, content_mode: job.content_mode,
    raw_content_approved: job.raw_content_approved === true, approval_reference: job.approval_reference || '',
    raw_content_retained: job.raw_content_retained === true,
    content_deleted_at: job.content_deleted_at || '',
    retention_expires_at: job.retention_expires_at,
    created_at: job.created_at, updated_at: job.updated_at,
  }
}

function safeText(value, maximum, fallback = '') {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'string') throw new Error('invalid analyzer text metadata')
  const result = value.trim()
  if (!result) return fallback
  if (result.length > maximum || /[\x00\r\n]/.test(result)) throw new Error('unsafe analyzer text metadata')
  return result
}

function safeConfidence(value) {
  if (value === undefined || value === null) return 0
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) throw new Error('invalid analyzer confidence')
  return value
}

function safeCategories(value) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) throw new Error('invalid analyzer categories')
  return [...new Set(value.slice(0, 32).map((item) => safeText(item, 64)).filter(Boolean))]
}

function safeAttackMappings(value) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) throw new Error('invalid attack mappings')
  return value.slice(0, 8).map((mapping) => ({
    framework: 'mitre_attack',
    technique_id: safeText(mapping.technique_id, 16, 'T0000'),
    technique_name: safeText(mapping.technique_name, 128) || undefined,
    mapping_origin: 'guardrail_inferred',
    mapping_confidence: mapping.mapping_confidence === undefined ? undefined : safeConfidence(mapping.mapping_confidence),
    attack_version: safeText(mapping.attack_version, 32) || undefined,
  })).filter((mapping) => /^T[0-9]{4}(?:\.[0-9]{3})?$/.test(mapping.technique_id))
}

function cleanUndefined(value) {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined))
}

function sanitizeFinding(finding, engine) {
  const kind = engine === 'presidio' ? 'pii' : safeText(finding.kind, 64, 'guardrail')
  return cleanUndefined({
    source: engine, kind,
    rule_id: safeText(finding.rule_id || finding.entity_type, 128) || undefined,
    severity: severityValues.has(finding.severity) ? finding.severity : 'medium',
    action: 'observe',
    description: safeText(finding.description, 500, 'Analyzer finding; matched content withheld'),
    confidence: finding.confidence === undefined && finding.score === undefined ? undefined : safeConfidence(finding.confidence ?? finding.score),
    data_categories: safeCategories(finding.data_categories).length ? safeCategories(finding.data_categories) : undefined,
    sensitivity: safeText(finding.sensitivity, 64) || undefined,
    movement_context: safeText(finding.movement_context, 128) || undefined,
    confidence_basis: safeText(finding.confidence_basis, 256) || undefined,
    policy_version: safeText(finding.policy_version, 128) || undefined,
    attack_mappings: engine === 'ai_guardrail' && safeAttackMappings(finding.attack_mappings).length ? safeAttackMappings(finding.attack_mappings) : undefined,
  })
}

function sanitizeFindings(value, engine) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) throw new Error('invalid analyzer findings')
  return value.slice(0, 64).map((finding) => sanitizeFinding(finding, engine))
}

function normalizeIntent(value) {
  if (!value) return undefined
  return cleanUndefined({
    label: safeText(value.label, 128, 'unclassified'), origin: 'inferred', confidence: safeConfidence(value.confidence),
    basis: safeText(value.basis, 500) || undefined,
    model_version: safeText(value.model_version, 128) || undefined,
    abstained: value.abstained === true,
    evaluated_at: safeText(value.evaluated_at, 64) || undefined,
  })
}

function errorClass(error) {
  if (['AbortError', 'TimeoutError'].includes(error?.name) || error?.code === 'ABORT_ERR' || error?.code === 23) return 'timeout'
  if (['over_budget', 'invalid_response'].includes(error?.message)) return error.message
  return 'unavailable'
}

async function responseText(response, maximum) {
  const declared = Number(response.headers.get('content-length') || 0)
  if (declared > maximum) throw new Error('over_budget')
  if (!response.body) return ''
  const reader = response.body.getReader()
  const chunks = []
  let size = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > maximum) {
        await reader.cancel()
        throw new Error('over_budget')
      }
      chunks.push(Buffer.from(value))
    }
  } finally {
    reader.releaseLock()
  }
  return Buffer.concat(chunks).toString('utf8')
}

async function postJSON(url, token, payload, signal) {
  let response
  try {
    response = await fetch(url, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(payload), signal,
    })
  } catch (error) {
    throw error
  }
  const text = await responseText(response, maxResponseBytes)
  if (!response.ok) throw new Error('unavailable')
  try {
    return JSON.parse(text || '{}')
  } catch {
    throw new Error('invalid_response')
  }
}

function displayProvider(provider) {
  return provider === 'gemini' ? 'Gemini' : 'Microsoft Copilot'
}

export function validateSemanticAnalysisRequest(input) {
  const valid = requestValidator(input)
  return { valid, error: valid ? '' : validationError(requestValidator) }
}

export function validateSemanticAnalysisResult(input) {
  const valid = resultValidator(input)
  return { valid, error: valid ? '' : validationError(resultValidator) }
}

export class SemanticAnalysisBroker {
  constructor({ store, persist = async () => {}, dataDir, env = process.env, analyzers = {}, autoStart = true, retryDelays = [5000, 30000, 120000] }) {
    this.store = store
    this.persist = persist
    this.env = env
    this.now = () => new Date()
    this.retryDelays = retryDelays
    this.enabled = env.THEMIS_SEMANTIC_ANALYSIS_ENABLED === '1'
    this.rawEnabled = env.THEMIS_SEMANTIC_RAW_ENABLED === '1'
    this.rawApprovalReferences = new Set(String(env.THEMIS_SEMANTIC_RAW_APPROVAL_REFERENCES || '').split(',').map((item) => item.trim()).filter(Boolean))
    this.endpointAllowlist = new Set(String(env.THEMIS_SEMANTIC_ENDPOINT_ALLOWLIST || '').split(',').map((item) => item.trim()).filter(Boolean))
    this.maxPending = Number(env.THEMIS_SEMANTIC_MAX_PENDING_PER_ENDPOINT || 4)
    this.maxGlobalPending = Number(env.THEMIS_SEMANTIC_MAX_PENDING || 1000)
    this.workerEnabled = this.enabled && autoStart && env.THEMIS_SEMANTIC_ANALYSIS_DISABLE_WORKER !== '1'
    this.keyRecord = loadKey(env.THEMIS_SEMANTIC_KEK_FILE || path.join(dataDir, 'keys', 'semantic-analysis-kek-v1.json'))
    this.analyzers = {
      presidio: analyzers.presidio || ((content, job, signal) => this.callPresidio(content, job, signal)),
      ai_guardrail: analyzers.ai_guardrail || ((content, job, signal) => this.callGuardrail(content, job, signal)),
    }
    this.processingPromise = null
    this.timer = null
    this.cleanupTimer = null
    this.controllers = new Map()
    this.closed = false
    this.store.semantic_analysis_jobs ||= []
    this.store.semantic_analysis_results ||= []
    for (const job of this.store.semantic_analysis_jobs) {
      if (job.status === 'processing') {
        job.status = 'queued'
        job.not_before = this.now().toISOString()
      }
      job.engine_results ||= {}
    }
  }

  async start() {
    if (!this.enabled) {
      const pending = this.store.semantic_analysis_jobs.filter((job) => !finalStatuses.has(job.status))
      for (const job of pending) await this.cancel(job.analysis_id, job.endpoint_id)
      return
    }
    await this.expireJobs()
    this.cleanupTimer = setInterval(() => { void this.expireJobs() }, 30000)
    this.cleanupTimer.unref()
    if (this.workerEnabled) this.schedule(0)
  }

  async close() {
    this.closed = true
    clearTimeout(this.timer)
    clearInterval(this.cleanupTimer)
    for (const controller of this.controllers.values()) controller.abort()
    await this.processingPromise
  }

  schedule(delay) {
    if (!this.workerEnabled || this.closed || this.timer) return
    this.timer = setTimeout(() => {
      this.timer = null
      void this.pump().catch(() => undefined)
    }, delay)
    this.timer.unref()
  }

  async submit(input, endpointID) {
    if (!this.enabled) throw httpError('semantic analysis is disabled by administrator policy', 503)
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw httpError('invalid semantic analysis request')
    const validation = validateSemanticAnalysisRequest(input)
    if (!validation.valid) throw httpError(`schema validation failed: ${validation.error}`)
    if (input.content.mode === 'raw' && !this.rawEnabled) throw httpError('raw semantic analysis is disabled by administrator policy', 403)
    if (input.content.mode === 'raw' && this.rawApprovalReferences.size && !this.rawApprovalReferences.has(input.content.approval_reference)) {
      throw httpError('raw semantic analysis approval reference is not authorized', 403)
    }
    if (input.endpoint_id !== endpointID) throw httpError('SIC endpoint identity does not match payload', 401)
    if (this.endpointAllowlist.size && !this.endpointAllowlist.has(endpointID)) throw httpError('endpoint is not authorized for semantic analysis', 403)
    const digest = requestDigest(input)
    const existing = this.store.semantic_analysis_jobs.find((job) => job.analysis_id === input.analysis_id && job.endpoint_id === endpointID)
    if (existing) {
      if (existing.request_digest !== digest) throw httpError('analysis_id is already used with different content', 409)
      return { status: 200, body: { accepted: true, duplicate: true, ...publicJob(existing) } }
    }
    const pending = this.store.semantic_analysis_jobs.filter((job) => ['queued', 'processing'].includes(job.status))
    if (pending.filter((job) => job.endpoint_id === endpointID).length >= this.maxPending) throw httpError('per-endpoint semantic analysis queue is full', 429)
    if (pending.length >= this.maxGlobalPending) throw httpError('global semantic analysis queue is full', 429)
    const now = this.now()
    const retentionMs = input.content.retention_seconds * 1000
    const job = {
      analysis_id: input.analysis_id, endpoint_id: endpointID, endpoint_user: input.endpoint_user || '',
      provider: input.provider, occurred_at: input.occurred_at, sensor: input.sensor, policy_hash: input.policy_hash,
      conversation: input.conversation, context: { ...(input.context || {}), local_findings: [] }, analysis: input.analysis,
      request_digest: digest, content_mode: input.content.mode, raw_content_retained: input.content.mode === 'raw',
      raw_content_approved: input.content.raw_content_approved, approval_reference: input.content.approval_reference || '',
      retention_expires_at: new Date(now.getTime() + retentionMs).toISOString(),
      status: 'queued', attempts: 0, engine_results: {}, created_at: now.toISOString(), updated_at: now.toISOString(),
      not_before: now.toISOString(), content_deleted_at: '',
    }
    job.encryption = encryptContent(job, { ...input.content, evidence_findings: input.context?.local_findings || [] }, this.keyRecord)
    this.store.semantic_analysis_jobs.push(job)
    await this.persist(this.store)
    this.schedule(0)
    return { status: 202, body: { accepted: true, ...publicJob(job) } }
  }

  status(analysisID, endpointID) {
    const job = this.store.semantic_analysis_jobs.find((item) => item.analysis_id === analysisID && item.endpoint_id === endpointID)
    if (!job) throw httpError('semantic analysis request not found', 404)
    return { status: 200, body: publicJob(job) }
  }

  results({ endpointID = '', provider = '', status = '', limit = 100 } = {}) {
    const safeLimit = Math.max(1, Math.min(100, Number.isInteger(limit) ? limit : 100))
    const items = this.store.semantic_analysis_results
      .filter((result) => (!endpointID || result.endpoint_id === endpointID) && (!status || result.status === status))
      .filter((result) => {
        if (!provider) return true
        const job = this.store.semantic_analysis_jobs.find((item) => item.analysis_id === result.analysis_id)
        return job?.provider === provider
      })
      .sort((left, right) => right.completed_at.localeCompare(left.completed_at)).slice(0, safeLimit)
    return { status: 200, body: { results: items, count: items.length } }
  }

  async cancel(analysisID, endpointID) {
    const job = this.store.semantic_analysis_jobs.find((item) => item.analysis_id === analysisID && item.endpoint_id === endpointID)
    if (!job) throw httpError('semantic analysis request not found', 404)
    if (finalStatuses.has(job.status)) return { status: 200, body: publicJob(job) }
    job.status = 'cancelled'
    this.controllers.get(analysisID)?.abort()
    await this.finalize(job, 'cancelled')
    return { status: 200, body: publicJob(job) }
  }

  deleteContent(job) {
    delete job.encryption
    job.raw_content_retained = false
    job.content_deleted_at = this.now().toISOString()
  }

  disposition(results) {
    const findings = results.flatMap((result) => result.findings || [])
    if (findings.some((finding) => ['high', 'critical'].includes(finding.severity))) return 'incident'
    return findings.length ? 'observe' : 'none'
  }

  async finalize(job, status) {
    this.deleteContent(job)
    job.status = status
    job.updated_at = this.now().toISOString()
    const results = job.analysis.engines.map((engine) => job.engine_results[engine] || {
      engine, status: status === 'cancelled' ? 'cancelled' : 'failed', duration_ms: 0, error_class: status === 'cancelled' ? 'cancelled' : 'unavailable', findings: [],
    })
    const result = {
      schema_version: 'themis.semantic_analysis_result.v1', analysis_id: job.analysis_id, endpoint_id: job.endpoint_id,
      completed_at: job.updated_at, status, disposition: this.disposition(results), policy_hash: job.policy_hash,
      correlation: { conversation_id: job.conversation.conversation_id, turn_id: job.conversation.turn_id },
      content_handling: { mode: job.content_mode, raw_content_retained: false, content_deleted_at: job.content_deleted_at },
      results,
    }
    const validation = validateSemanticAnalysisResult(result)
    if (!validation.valid) throw new Error(`semantic analysis result validation failed: ${validation.error}`)
    const existing = this.store.semantic_analysis_results.findIndex((item) => item.analysis_id === result.analysis_id)
    if (existing >= 0) this.store.semantic_analysis_results[existing] = result
    else this.store.semantic_analysis_results.push(result)
    await this.persist(this.store)
  }

  async runEngine(engine, content, job, signal) {
    const started = Date.now()
    try {
      const response = await this.analyzers[engine](content, job, signal)
      const result = { engine, status: 'completed', duration_ms: Math.min(300000, Math.max(0, Date.now() - started)), findings: [] }
      if (engine === 'presidio') {
        const settings = getPresidioSettings(this.store)
        const matches = Array.isArray(response) ? response : response.matches
        if (!Array.isArray(matches)) throw new Error('invalid_response')
        const findings = []
        for (const match of matches.slice(0, 64)) {
          const entity = safeText(match.entity_type, 64)
          if (!entity) throw new Error('invalid_response')
          const score = safeConfidence(match.score)
          const override = settings.entities?.[entity] || {}
          const mode = override.mode || (['DATE_TIME', 'LOCATION'].includes(entity) ? settings.contextual_mode : entity === 'PERSON' ? settings.person_mode : defaultEntityMode(entity))
          const threshold = override.minimum_score ?? settings.minimum_score
          if (score < threshold || mode === 'suppress') continue
          findings.push(sanitizeFinding({
            entity_type: entity, score,
            severity: mode === 'balanced' ? (entity === 'PERSON' ? 'medium' : 'low') : 'high',
            description: `Presidio detected ${entity}; matched value withheld`,
            data_categories: [entity],
          }, 'presidio'))
        }
        result.findings = findings
      } else {
        result.findings = sanitizeFindings(response.findings, 'ai_guardrail')
        const intent = normalizeIntent(response.intent)
        if (intent) result.intent = intent
        if (response.action === 'block' && !result.findings.length) {
          result.findings.push({ source: 'ai_guardrail', kind: 'guardrail', severity: 'high', action: 'observe', description: 'AI Guardrail reported a policy match; no blocking was applied' })
        }
      }
      return result
    } catch (error) {
      return {
        engine, status: errorClass(error) === 'timeout' ? 'timeout' : 'failed',
        duration_ms: Math.min(300000, Math.max(0, Date.now() - started)), error_class: errorClass(error), findings: [],
      }
    }
  }

  async processJob(job) {
    if (finalStatuses.has(job.status)) return
    if (Date.parse(job.retention_expires_at) <= this.now().getTime()) {
      await this.cancel(job.analysis_id, job.endpoint_id)
      return
    }
    job.status = 'processing'
    job.attempts += 1
    job.updated_at = this.now().toISOString()
    await this.persist(this.store)
    const content = decryptContent(job, this.keyRecord)
    const controller = new AbortController()
    this.controllers.set(job.analysis_id, controller)
    try {
      const timeout = AbortSignal.timeout(job.analysis.timeout_seconds * 1000)
      const signal = AbortSignal.any([controller.signal, timeout])
      const pending = job.analysis.engines.filter((engine) => job.engine_results[engine]?.status !== 'completed')
      const results = await Promise.all(pending.map(async (engine) => [engine, await this.runEngine(engine, content, job, signal)]))
      for (const [engine, result] of results) job.engine_results[engine] = result
    } finally {
      this.controllers.delete(job.analysis_id)
    }
    if (job.status === 'cancelled') return
    const completed = job.analysis.engines.filter((engine) => job.engine_results[engine]?.status === 'completed').length
    const failed = job.analysis.engines.length - completed
    if (failed && job.attempts <= this.retryDelays.length) {
      const delay = this.retryDelays[job.attempts - 1]
      job.status = 'queued'
      job.not_before = new Date(this.now().getTime() + delay).toISOString()
      job.updated_at = this.now().toISOString()
      await this.persist(this.store)
      this.schedule(delay)
      return
    }
    const status = completed === job.analysis.engines.length ? 'completed' : completed ? 'partial' : 'failed'
    await this.finalize(job, status)
  }

  async pump() {
    if (this.processingPromise || this.closed) return this.processingPromise
    const now = this.now().getTime()
    const job = this.store.semantic_analysis_jobs
      .filter((item) => item.status === 'queued' && Date.parse(item.not_before || item.created_at) <= now)
      .sort((left, right) => left.created_at.localeCompare(right.created_at))[0]
    if (!job) return undefined
    this.processingPromise = this.processJob(job).catch(async () => {
      for (const engine of job.analysis.engines) {
        if (job.engine_results[engine]?.status !== 'completed') job.engine_results[engine] = { engine, status: 'failed', duration_ms: 0, error_class: 'invalid_response', findings: [] }
      }
      await this.finalize(job, 'failed')
    }).finally(() => { this.processingPromise = null })
    await this.processingPromise
    this.schedule(0)
  }

  async drain() {
    while (this.store.semantic_analysis_jobs.some((job) => job.status === 'queued' && Date.parse(job.not_before || job.created_at) <= this.now().getTime())) {
      await this.pump()
    }
    await this.processingPromise
  }

  async expireJobs() {
    const expired = this.store.semantic_analysis_jobs.filter((job) => !finalStatuses.has(job.status) && Date.parse(job.retention_expires_at) <= this.now().getTime())
    for (const job of expired) await this.cancel(job.analysis_id, job.endpoint_id)
  }

  summary() {
    const pending = this.store.semantic_analysis_jobs.filter((job) => ['queued', 'processing'].includes(job.status))
    const rawPending = pending.filter((job) => job.content_mode === 'raw' && job.encryption)
    const oldestRaw = rawPending.map((job) => Date.parse(job.created_at)).sort((left, right) => left - right)[0]
    const resultsByStatus = {}
    for (const result of this.store.semantic_analysis_results) resultsByStatus[result.status] = (resultsByStatus[result.status] || 0) + 1
    const queueByAnalyzer = { presidio: 0, ai_guardrail: 0 }
    for (const job of pending) {
      for (const engine of job.analysis.engines) {
        if (job.engine_results[engine]?.status !== 'completed') queueByAnalyzer[engine] += 1
      }
    }
    return {
      enabled: this.enabled, raw_enabled: this.rawEnabled,
      endpoint_allowlist_enabled: this.endpointAllowlist.size > 0, endpoint_allowlist_count: this.endpointAllowlist.size,
      queue_depth: pending.length, queue_by_analyzer: queueByAnalyzer,
      results_by_status: resultsByStatus, results_total: this.store.semantic_analysis_results.length,
      raw_content_pending: rawPending.length,
      oldest_raw_content_seconds: oldestRaw ? Math.max(0, Math.floor((this.now().getTime() - oldestRaw) / 1000)) : 0,
    }
  }

  async callPresidio(content, _job, signal) {
    const url = this.env.THEMIS_SEMANTIC_PRESIDIO_URL || 'http://presidio:3000/analyze'
    return postJSON(url, this.env.THEMIS_PRESIDIO_TOKEN || '', { text: content.text, language: content.language }, signal)
  }

  async callGuardrail(content, job, signal) {
    const url = this.env.THEMIS_SEMANTIC_GUARDRAIL_URL || 'http://guardrail:9080/evaluate'
    const outbound = content.outbound_text ?? content.text
    const inbound = content.inbound_text || ''
    const payload = {
      text: '',
      turn: { outbound_text: outbound, inbound_text: inbound, complete: job.conversation.complete, outbound_events: 1, inbound_events: inbound ? 1 : 0 },
      transport: 'http', direction: 'outbound', session_id: job.conversation.conversation_id,
      host: job.context.host || '', service_name: job.provider, identity_source: 'verified-local-extension',
      attribution: {
        provider: displayProvider(job.provider), channel: 'browser_extension', evidence: 'native_messaging_conversation', confidence: 0.98,
        shadow_ai: false, service_name: job.provider, identity_source: 'verified-local-extension',
      },
      evidence_findings: content.evidence_findings || [], policy_hash: job.policy_hash, evaluation_mode: 'shadow',
    }
    return postJSON(url, this.env.THEMIS_GUARDRAIL_TOKEN || this.env.THEMIS_MANAGEMENT_TOKEN || '', payload, signal)
  }
}
