import { listURLCandidates } from './url_candidates.mjs'
import { ensureURLClassificationState, listURLClassificationJobs } from './url_classification.mjs'
import { changeReviewed, submitReviewed } from './reviewed_url_classifications.mjs'
import { normalizeReviewedComment } from './reviewed_url_validation.mjs'

const actor = 'management-admin'
const isUnknown = (verdict) => Array.isArray(verdict?.categories) && verdict.categories.length === 1 && verdict.categories[0] === 'unknown'
const clone = (value) => structuredClone(value)

export async function handleURLClassificationRequest(req, res, url, context) {
  const pathname = url.pathname
  if (!pathname.startsWith('/api/url-classification/')) return false
  const { store, persist, publisher, recheck, runtimeStatus, retryJob, body, json } = context
  try {
    if (req.method === 'GET' && pathname === '/api/url-classification/status') {
      json(res, 200, runtimeStatus()); return true
    }
    if (req.method === 'GET' && pathname === '/api/url-classification/candidates') {
      json(res, 200, listURLCandidates(store)); return true
    }
    if (req.method === 'GET' && pathname === '/api/url-classification/jobs') {
      json(res, 200, listURLClassificationJobs(store)); return true
    }
    if (req.method === 'GET' && pathname === '/api/url-classification/suggestions') {
      json(res, 200, { suggestions: clone(ensureURLClassificationState(store).suggestions.slice(-500).reverse()) }); return true
    }
    const retryMatch = pathname.match(/^\/api\/url-classification\/jobs\/(urj-[0-9a-f-]{36})\/retry$/)
    if (req.method === 'POST' && retryMatch) {
      const input = await body()
      const rationale = normalizeReviewedComment(input.rationale)
      if (!rationale) throw new Error('retry rationale is required')
      if (typeof retryJob !== 'function') throw Object.assign(new Error('URL classification worker is disabled'), { statusCode: 503 })
      const job = await retryJob(retryMatch[1], { rationale, actor })
      json(res, 202, clone(job)); return true
    }
    const match = pathname.match(/^\/api\/url-classification\/suggestions\/(urs-[0-9a-f-]{36})$/)
    if (req.method === 'PATCH' && match) {
      const state = ensureURLClassificationState(store)
      const suggestion = state.suggestions.find((entry) => entry.suggestion_id === match[1])
      if (!suggestion) throw Object.assign(new Error('AI URL suggestion not found'), { statusCode: 404 })
      if (suggestion.status !== 'suggested' || suggestion.decision !== 'suggest') throw new Error('only suggested AI classifications can be reviewed')
      const input = await body()
      if (!['approve', 'reject'].includes(input.action)) throw new Error('invalid AI suggestion review action')
      const rationale = normalizeReviewedComment(input.rationale)
      if (!rationale) throw new Error('review rationale is required')
      const job = state.entries.find((entry) => entry.job_id === suggestion.job_id)
      const candidate = store.url_classification_candidates?.entries?.find((entry) => entry.candidate_id === suggestion.candidate_id)
      if (input.action === 'reject') {
        suggestion.status = 'rejected'
        suggestion.publication_status = 'not_published'
        suggestion.reviewer = actor
        suggestion.rationale = rationale
        suggestion.reviewed_at = new Date().toISOString()
        if (job) { job.state = 'rejected'; job.updated_at = suggestion.reviewed_at }
        if (candidate) candidate.state = 'rejected'
        state.revision += 1
        await persist(store)
        json(res, 200, clone(suggestion)); return true
      }

      if (!isUnknown(await recheck(suggestion.host))) throw Object.assign(new Error('destination verdict changed; reload before reviewing'), { statusCode: 409 })
      const categories = input.corrected_categories === undefined ? suggestion.categories : input.corrected_categories
      const pending = submitReviewed(store, {
        url: `https://${suggestion.host}/`, categories, comment: rationale, suggestion_id: suggestion.suggestion_id,
      }, actor, 'approved_ai')
      const approved = changeReviewed(store, pending.id, 'approve', {}, actor)
      suggestion.status = 'approved'
      suggestion.publication_status = 'pending'
      suggestion.reviewer = actor
      suggestion.rationale = rationale
      suggestion.reviewed_entry_id = approved.id
      suggestion.reviewed_at = new Date().toISOString()
      if (job) { job.state = 'approved'; job.updated_at = suggestion.reviewed_at }
      if (candidate) { candidate.state = 'resolved'; candidate.last_error_class = '' }
      state.revision += 1
      await persist(store)
      try {
        await publisher.publish(store, persist)
        suggestion.publication_status = 'published'
        await persist(store)
      } catch (error) {
        suggestion.publication_status = 'failed'
        await persist(store)
        throw error
      }
      json(res, 200, clone(suggestion)); return true
    }
    json(res, 404, { error: 'AI URL classification route not found' })
  } catch (error) {
    json(res, error.statusCode || (error.message === 'request too large' ? 413 : 400), { error: error.message })
  }
  return true
}
