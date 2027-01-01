import { changeReviewed, importReviewed, reviewedList, reviewedSnapshot, submitReviewed } from './reviewed_url_classifications.mjs'

const actor = 'management-admin'

function synchronizeSuggestionPublications(store, publishedRevision) {
  const entries = reviewedList(store).entries
  let changed = false
  for (const suggestion of store.url_classification_jobs?.suggestions || []) {
    if (suggestion.status !== 'approved' || suggestion.publication_status !== 'failed') continue
    const entry = entries.find((item) => item.id === suggestion.reviewed_entry_id && item.suggestion_id === suggestion.suggestion_id)
    if (!entry || entry.status !== 'approved' || entry.revision > publishedRevision) continue
    suggestion.publication_status = 'published'
    changed = true
  }
  return changed
}

export async function handleReviewedURLRequest(req, res, url, context) {
  const pathname = url.pathname
  if (!pathname.startsWith('/api/reviewed-url-classifications')) return false
  const { store, persist, publisher, body, json } = context
  try {
    if (req.method === 'GET' && pathname === '/api/reviewed-url-classifications') {
      const { audit, ...summary } = reviewedList(store)
      json(res, 200, summary); return true
    }
    if (req.method === 'GET' && pathname === '/api/reviewed-url-classifications/audit') {
      json(res, 200, { audit: reviewedList(store).audit.slice(-500).reverse() }); return true
    }
    if (req.method === 'POST' && pathname === '/api/reviewed-url-classifications') {
      const entry = submitReviewed(store, await body(), actor)
      await persist(store); json(res, 201, entry); return true
    }
    if (req.method === 'POST' && pathname === '/api/reviewed-url-classifications/import') {
      const input = await body(2200000)
      const result = importReviewed(store, input.content, actor, input.allow_internal === true)
      await persist(store); json(res, 201, result); return true
    }
    if (req.method === 'POST' && pathname === '/api/reviewed-url-classifications/reconcile') {
      const result = await publisher.publish(store, persist)
      if (synchronizeSuggestionPublications(store, result.revision)) await persist(store)
      json(res, 200, result); return true
    }
    const match = pathname.match(/^\/api\/reviewed-url-classifications\/(rv-[0-9a-f-]+)$/)
    if (req.method === 'PATCH' && match) {
      const input = await body()
      const before = reviewedSnapshot(store).revision
      const entry = changeReviewed(store, match[1], input.action, input, actor)
      await persist(store)
      if (reviewedSnapshot(store).revision !== before) await publisher.publish(store, persist)
      json(res, 200, entry); return true
    }
    json(res, 404, { error: 'reviewed classification route not found' })
  } catch (error) {
    json(res, error.statusCode || (error.message === 'request too large' ? 413 : 400), { error: error.message, ...(error.row_errors ? { row_errors: error.row_errors } : {}) })
  }
  return true
}
