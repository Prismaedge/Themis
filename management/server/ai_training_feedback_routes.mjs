import { submitAIFeedback, changeAIFeedback, listAIFeedback, auditAIFeedback, exportAIFeedback } from './ai_training_feedback.mjs'

const actor = 'management-admin'

export async function handleAIFeedbackRequest(req, res, url, { store, persist, body, json, ndjson }) {
  const pathname = url.pathname
  if (pathname !== '/api/ai-training-feedback' && !pathname.startsWith('/api/ai-training-feedback/')) return false
  try {
    if (req.method === 'GET' && pathname === '/api/ai-training-feedback') {
      json(res, 200, listAIFeedback(store))
      return true
    }
    if (req.method === 'POST' && pathname === '/api/ai-training-feedback') {
      const entry = submitAIFeedback(store, await body(32768), actor)
      await persist(store)
      json(res, 201, entry)
      return true
    }
    if (req.method === 'GET' && pathname === '/api/ai-training-feedback/audit') {
      json(res, 200, { audit: auditAIFeedback(store) })
      return true
    }
    if (req.method === 'GET' && pathname === '/api/ai-training-feedback/export') {
      const result = exportAIFeedback(store)
      ndjson(res, result.body, `themis-url-feedback-r${result.dataset_revision}.ndjson`)
      return true
    }
    const match = pathname.match(/^\/api\/ai-training-feedback\/(tf-[0-9a-f-]+)$/)
    if (req.method === 'PATCH' && match) {
      const input = await body(32768), entry = changeAIFeedback(store, match[1], input.action, actor)
      await persist(store)
      json(res, 200, entry)
      return true
    }
    json(res, 404, { error: 'AI feedback route not found' })
  } catch (error) {
    json(res, error.statusCode || 400, { error: error.message })
  }
  return true
}
