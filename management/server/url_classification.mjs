import { randomUUID } from 'node:crypto'

import { validateClassificationResult } from './url_classification_gateway.mjs'

const activeStates = new Set(['pending', 'fetching', 'analyzing'])
const retryableErrors = new Set(['timeout', 'unavailable', 'fetch_failed', 'model_unavailable'])
const knownErrors = new Set(['timeout', 'unavailable', 'fetch_failed', 'fetch_forbidden', 'certificate_failed', 'model_unavailable', 'invalid_response', 'invalid_identity_response', 'blocked_destination', 'too_large', 'unsupported_content', 'admin_disabled'])
const isUnknown = (verdict) => Array.isArray(verdict?.categories) && verdict.categories.length === 1 && verdict.categories[0] === 'unknown'
const clone = (value) => structuredClone(value)

export function ensureURLClassificationState(store) {
  const state = store.url_classification_jobs ||= {}
  state.revision ||= 0
  state.entries ||= []
  state.suggestions ||= []
  return state
}

export function listURLClassificationJobs(store) {
  const state = ensureURLClassificationState(store)
  return { revision: state.revision, entries: clone(state.entries.slice(-500).reverse()), suggestions: clone(state.suggestions.slice(-500).reverse()) }
}

function errorClass(error, fallback) {
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError') return 'timeout'
  const value = String(error?.code || error?.message || '')
  if (knownErrors.has(value)) return value
  if (/invalid classification|invalid JSON/i.test(value)) return 'invalid_response'
  if (/timeout/i.test(value)) return 'timeout'
  return fallback
}

export class URLClassificationBroker {
  constructor({
    store, persist, recheck, fetchEvidence, classify, identifyProduct, concurrency = 2, maxPending = 1000,
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    now = () => new Date().toISOString(),
    schedule = (callback) => setImmediate(callback),
  }) {
    if (!store || !persist || !recheck || !fetchEvidence || !classify) throw new Error('URL classification broker dependencies are required')
    Object.assign(this, { store, persist, recheck, fetchEvidence, classify, identifyProduct, sleep, now, schedule })
    this.concurrency = Math.max(1, Math.min(2, Number(concurrency) || 2))
    this.maxPending = Math.max(1, Math.min(1000, Number(maxPending) || 1000))
    this.queue = []
    this.active = 0
    this.started = false
    this.accepting = false
    this.closed = false
    this.lastErrorClass = ''
  }

  candidate(id) {
    return this.store.url_classification_candidates?.entries?.find((entry) => entry.candidate_id === id)
  }

  async changed(state) {
    state.revision += 1
    await this.persist(this.store)
  }

  async start() {
    if (this.started) return
    const state = ensureURLClassificationState(this.store)
    let recovered = false
    for (const job of state.entries) {
      if (!activeStates.has(job.state)) continue
      if (job.attempts >= 3) {
        job.state = 'failed'
        job.error_class ||= 'retry_exhausted'
        job.model_state = 'not_run'
        const candidate = this.candidate(job.candidate_id)
        if (candidate) { candidate.state = 'failed'; candidate.last_error_class = job.error_class }
      } else {
        job.state = 'pending'
        job.fetch_state = 'pending'
        job.model_state = 'pending'
        job.error_class = ''
        job.updated_at = this.now()
        this.queue.push(job.job_id)
        const candidate = this.candidate(job.candidate_id)
        if (candidate) candidate.state = 'pending'
      }
      recovered = true
    }
    if (recovered) await this.changed(state)
    this.started = true
    this.accepting = true
    this.closed = false
    this.pump()
  }

  async submit(candidate) {
    if (!this.started || !this.accepting) throw new Error('URL classification broker is not accepting work')
    const state = ensureURLClassificationState(this.store)
    const current = this.candidate(candidate?.candidate_id)
    if (!current || current.host !== candidate.host || ['resolved', 'expired'].includes(current.state)) return null
    if (state.entries.some((job) => job.candidate_id === current.candidate_id && !['cancelled'].includes(job.state))) return null
    if (state.entries.filter((job) => activeStates.has(job.state)).length >= this.maxPending) throw new Error('URL classification pending job capacity reached')
    const at = this.now()
    const job = {
      schema_version: 'themis.url_classification_job.v1', job_id: `urj-${randomUUID()}`, candidate_id: current.candidate_id,
      host: current.host, state: 'pending', fetch_state: 'pending', model_state: 'pending', attempts: 0,
      analysis_revision: (current.analysis_revision || 0) + 1, error_class: '', cancellation_reason: '', suggestion_id: '',
      created_at: at, updated_at: at,
    }
    state.entries.push(job)
    this.queue.push(job.job_id)
    current.state = 'pending'
    try { await this.changed(state) }
    catch (error) {
      state.entries.pop()
      this.queue.pop()
      throw error
    }
    this.pump()
    return clone(job)
  }

  async retry(jobID, { rationale, actor } = {}) {
    if (!this.started || !this.accepting) throw new Error('URL classification broker is not accepting work')
    const reason = String(rationale || '').trim()
    const requestedBy = String(actor || '').trim()
    if (!reason || reason.length > 500) throw new Error('retry rationale is required')
    if (!requestedBy || requestedBy.length > 64) throw new Error('retry actor is required')
    const state = ensureURLClassificationState(this.store)
    const previous = state.entries.find((entry) => entry.job_id === jobID)
    if (!previous || previous.state !== 'failed') throw new Error('only failed URL classification jobs can be retried')
    const current = this.candidate(previous.candidate_id)
    if (!current || current.host !== previous.host || ['resolved', 'expired'].includes(current.state)) throw new Error('URL classification retry candidate is unavailable')
    if (state.entries.some((entry) => entry.candidate_id === current.candidate_id && activeStates.has(entry.state))) throw new Error('URL classification candidate already has active work')
    if (state.entries.filter((entry) => entry.candidate_id === current.candidate_id).length >= 8) throw new Error('URL classification retry history capacity reached')
    const at = this.now()
    const job = {
      schema_version: 'themis.url_classification_job.v1', job_id: `urj-${randomUUID()}`, candidate_id: current.candidate_id,
      host: current.host, state: 'pending', fetch_state: 'pending', model_state: 'pending', attempts: 0,
      analysis_revision: Math.max(current.analysis_revision || 0, previous.analysis_revision || 0) + 1, error_class: '', cancellation_reason: '', suggestion_id: '',
      retry_of_job_id: previous.job_id, retry_rationale: reason, retry_requested_by: requestedBy, retry_requested_at: at,
      created_at: at, updated_at: at,
    }
    const candidateBefore = structuredClone(current)
    state.entries.push(job)
    this.queue.push(job.job_id)
    Object.assign(current, { state: 'pending', attempts: 0, analysis_revision: job.analysis_revision, last_error_class: '' })
    try { await this.changed(state) }
    catch (error) {
      state.entries.pop()
      this.queue.pop()
      Object.assign(current, candidateBefore)
      throw error
    }
    this.pump()
    return clone(job)
  }

  pump() {
    while (!this.closed && this.active < this.concurrency && this.queue.length) {
      const id = this.queue.shift()
      this.active += 1
      this.schedule(() => {
        void this.run(id).catch((error) => {
          this.lastErrorClass = errorClass(error, 'persistence_failed')
        }).finally(() => {
          this.active -= 1
          this.pump()
        })
      })
    }
  }

  async resolveIfChanged(job, state) {
    if (isUnknown(await this.recheck(job.host))) return false
    job.state = 'cancelled'
    job.cancellation_reason = 'verdict_changed'
    job.updated_at = this.now()
    const candidate = this.candidate(job.candidate_id)
    if (candidate) { candidate.state = 'resolved'; candidate.last_error_class = '' }
    await this.changed(state)
    return true
  }

  async run(id) {
    const state = ensureURLClassificationState(this.store)
    const job = state.entries.find((entry) => entry.job_id === id)
    if (!job || job.state !== 'pending') return
    const candidate = this.candidate(job.candidate_id)
    if (!candidate) {
      job.state = 'cancelled'
      job.cancellation_reason = 'candidate_missing'
      await this.changed(state)
      return
    }

    while (job.attempts < 3) {
      if (await this.resolveIfChanged(job, state)) return
      job.attempts += 1
      job.state = 'fetching'
      job.fetch_state = 'fetching'
      job.model_state = 'pending'
      if (this.identifyProduct) {
        job.identity_state = 'pending'
        delete job.product_identity
      }
      job.error_class = ''
      job.updated_at = this.now()
      candidate.state = 'fetching'
      candidate.attempts = job.attempts
      await this.changed(state)

      let page
      try { page = await this.fetchEvidence(job.host) }
      catch (error) {
        const kind = errorClass(error, 'fetch_failed')
        if (await this.retryOrFail(job, candidate, state, kind, 'fetch')) return
        continue
      }

      job.state = 'analyzing'
      job.fetch_state = page.fetch_status || 'success'
      job.model_state = 'analyzing'
      job.updated_at = this.now()
      candidate.state = 'analyzing'
      await this.changed(state)
      if (await this.resolveIfChanged(job, state)) return

      let identity
      if (this.identifyProduct) {
        job.identity_state = 'identifying'
        await this.changed(state)
        try {
          identity = await this.identifyProduct({ host: job.host, ...page })
          if (!identity || typeof identity.ai_role !== 'string') throw Object.assign(new Error('invalid product identity'), { code: 'invalid_identity_response' })
        } catch (error) {
          const kind = errorClass(error, 'invalid_identity_response')
          job.identity_state = retryableErrors.has(kind) && job.attempts < 3 ? 'pending' : 'failed'
          if (await this.retryOrFail(job, candidate, state, kind, 'model')) return
          continue
        }
        job.identity_state = identity.ai_role === 'unknown' ? 'unknown' : 'completed'
        job.product_identity = identity
        await this.changed(state)
      }

      let classification
      try { classification = await this.classify({ host: job.host, ...page, product_identity: identity }) }
      catch (error) {
        const kind = errorClass(error, 'model_unavailable')
        if (await this.retryOrFail(job, candidate, state, kind, 'model')) return
        continue
      }
      if (await this.resolveIfChanged(job, state)) return
      if (!classification || !['suggest', 'abstain'].includes(classification.decision)) {
        await this.fail(job, candidate, state, 'invalid_response', 'model')
        return
      }
      if (!['v1', 'v2'].includes(classification.skill_version)) {
        await this.fail(job, candidate, state, 'invalid_response', 'model')
        return
      }
      try { validateClassificationResult(classification, { host: job.host, ...page }, classification.model_version, classification.skill_version) }
      catch {
        await this.fail(job, candidate, state, 'invalid_response', 'model')
        return
      }
      let abstentionReason = ''
      if (identity && classification.categories.includes('ai_tools') && identity.ai_role !== 'core_product') {
        classification = { ...classification, decision: 'abstain', categories: [], primary_category: '', confidence: 0 }
        abstentionReason = 'ai_centrality_not_supported'
      }

      const status = classification.decision === 'suggest' ? 'suggested' : 'abstained'
      const suggestion = {
        schema_version: 'themis.url_classification_suggestion.v1', suggestion_id: `urs-${randomUUID()}`,
        job_id: job.job_id, candidate_id: job.candidate_id, host: job.host,
        categories: [...classification.categories], primary_category: classification.primary_category,
        decision: classification.decision, confidence: classification.confidence, confidence_basis: classification.confidence_basis,
        analysis_mode: classification.analysis_mode, fetch_status: classification.fetch_status,
        final_url: classification.final_url, content_language: classification.content_language,
        content_truncated: classification.content_truncated, evidence_content_sha256: classification.evidence_content_sha256,
        extraction_version: classification.extraction_version, taxonomy_version: classification.taxonomy_version,
        skill_id: classification.skill_id, skill_version: classification.skill_version, model_version: classification.model_version,
        adapter_version: classification.adapter_version, status, publication_status: 'not_published', reviewer: '', rationale: '', reviewed_entry_id: '',
        ...(identity ? { product_identity: identity } : {}), ...(abstentionReason ? { abstention_reason: abstentionReason } : {}),
        reviewed_at: '', created_at: this.now(),
      }
      state.suggestions.push(suggestion)
      job.state = status
      job.model_state = status
      job.suggestion_id = suggestion.suggestion_id
      job.error_class = ''
      job.updated_at = this.now()
      candidate.state = status
      candidate.analysis_revision = job.analysis_revision
      candidate.last_error_class = ''
      await this.changed(state)
      return
    }
  }

  async retryOrFail(job, candidate, state, kind, stage) {
    if (!retryableErrors.has(kind) || job.attempts >= 3) {
      await this.fail(job, candidate, state, kind, stage)
      return true
    }
    job.state = 'pending'
    job.fetch_state = stage === 'fetch' ? kind : job.fetch_state
    job.model_state = stage === 'model' ? 'pending' : 'not_run'
    job.error_class = kind
    job.updated_at = this.now()
    candidate.state = 'pending'
    candidate.last_error_class = kind
    await this.changed(state)
    await this.sleep(Math.min(300000, job.attempts * 60000))
    return false
  }

  async fail(job, candidate, state, kind, stage) {
    job.state = 'failed'
    job.error_class = kind
    job.fetch_state = stage === 'fetch' ? kind : job.fetch_state
    job.model_state = stage === 'model' ? 'failed' : 'not_run'
    job.updated_at = this.now()
    candidate.state = 'failed'
    candidate.last_error_class = kind
    await this.changed(state)
  }

  list() {
    return listURLClassificationJobs(this.store)
  }

  summary() {
    const state = ensureURLClassificationState(this.store)
    const counts = { pending: 0, fetching: 0, analyzing: 0, suggested: 0, abstained: 0, failed: 0, cancelled: 0, approved: 0, rejected: 0 }
    for (const job of state.entries) counts[job.state] = (counts[job.state] || 0) + 1
    return { ...counts, queued: this.queue.length, active: this.active, max_pending: this.maxPending, workers: this.concurrency, last_error_class: this.lastErrorClass }
  }

  async close() {
    this.accepting = false
    while (this.queue.length || this.active) {
      this.pump()
      await new Promise((resolve) => setImmediate(resolve))
    }
    this.closed = true
    this.started = false
  }
}
