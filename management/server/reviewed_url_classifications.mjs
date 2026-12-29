import { randomUUID } from 'node:crypto'
import { canonicalReviewedCategories, normalizeReviewedComment, normalizeReviewedDestination, parseReviewedCSV } from './reviewed_url_validation.mjs'

const active = new Set(['pending', 'approved'])
const now = () => new Date().toISOString()
const clone = (value) => structuredClone(value)

export function ensureReviewedState(store) {
  const current = store.reviewed_url_classifications ||= {}
  current.revision ||= 0
  current.updated_at ||= ''
  current.entries ||= []
  current.audit ||= []
  current.publication ||= { published_revision: 0, status: 'never', error_class: '', updated_at: '' }
  return current
}

function audit(state, entry, action, actor, fromStatus, toStatus) {
  state.audit.push({ id: randomUUID(), entry_id: entry.id, host: entry.host, action, actor, from_status: fromStatus, to_status: toStatus, revision: state.revision, occurred_at: now() })
}

function insert(store, input, source, actor) {
  const state = ensureReviewedState(store)
  const destination = normalizeReviewedDestination(input.url, input.allow_internal === true)
  const categories = canonicalReviewedCategories(input.categories)
  const comment = normalizeReviewedComment(input.comment)
  const duplicate = state.entries.find((entry) => entry.host === destination.host && active.has(entry.status))
  if (duplicate) throw new Error(`active classification already exists for ${destination.host}`)
  let entry = state.entries.find((item) => item.host === destination.host)
  const previous = entry?.status || 'new'
  if (entry) {
    Object.assign(entry, { categories, comment, source, status: 'pending', updated_at: now() })
    if (source === 'approved_ai') entry.suggestion_id = input.suggestion_id
    else delete entry.suggestion_id
  } else {
    if (state.entries.filter((item) => item.status === 'approved').length >= 10000) throw new Error('reviewed classification capacity reached')
    entry = { id: `rv-${randomUUID()}`, host: destination.host, url_scope: 'host', categories, comment, source, status: 'pending', created_at: now(), updated_at: now(), revision: 0 }
    if (source === 'approved_ai') entry.suggestion_id = input.suggestion_id
    state.entries.push(entry)
  }
  audit(state, entry, previous === 'new' ? 'submitted' : 'resubmitted', actor, previous, 'pending')
  return clone(entry)
}

export function submitReviewed(store, input, actor = 'management-admin', source = 'manual') {
  if (!['manual', 'approved_ai'].includes(source)) throw new Error('invalid reviewed classification source')
  if (source === 'approved_ai' && !/^urs-[0-9a-f-]{36}$/.test(String(input.suggestion_id || ''))) throw new Error('AI suggestion provenance is required')
  return insert(store, input, source, actor)
}

export function importReviewed(store, content, actor = 'management-admin', allowInternal = false) {
  let rows
  try { rows = parseReviewedCSV(content) }
  catch (error) { throw Object.assign(error, { row_errors: [{ row: error.row || 1, message: error.message }] }) }
  const state = ensureReviewedState(store)
  const seen = new Set()
  for (const row of rows) {
    try {
      const { host } = normalizeReviewedDestination(row.url, allowInternal)
      if (seen.has(host) || state.entries.some((entry) => entry.host === host && active.has(entry.status))) throw new Error('active classification already exists')
      seen.add(host)
    } catch (error) { throw Object.assign(new Error(`row ${row.row}: ${error.message}`), { row: row.row, row_errors: [{ row: row.row, message: error.message }] }) }
  }
  for (const row of rows) insert(store, { ...row, allow_internal: allowInternal }, 'csv_import', actor)
  return { imported: rows.length, status: 'pending' }
}

export function changeReviewed(store, id, action, input = {}, actor = 'management-admin') {
  const state = ensureReviewedState(store)
  const entry = state.entries.find((item) => item.id === id)
  if (!entry) throw Object.assign(new Error('reviewed classification not found'), { statusCode: 404 })
  const previous = entry.status
  if (action === 'edit') {
    if (previous !== 'pending') throw new Error('only pending entries can be edited')
    entry.categories = canonicalReviewedCategories(input.categories)
    entry.comment = normalizeReviewedComment(input.comment)
  } else if (action === 'approve') {
    if (previous !== 'pending') throw new Error('only pending entries can be approved')
    entry.status = 'approved'
  } else if (action === 'reject') {
    if (previous !== 'pending') throw new Error('only pending entries can be rejected')
    entry.status = 'rejected'
  } else if (action === 'revoke') {
    if (previous !== 'approved') throw new Error('only approved entries can be revoked')
    entry.status = 'revoked'
  } else throw new Error('invalid review action')
  if (['approve', 'revoke'].includes(action)) {
    if (state.revision >= Number.MAX_SAFE_INTEGER) throw new Error('reviewed classification revision space exhausted')
    state.revision += 1
    entry.revision = state.revision
    state.updated_at = now()
  }
  entry.updated_at = now()
  audit(state, entry, action === 'approve' ? 'approved' : action === 'revoke' ? 'revoked' : action === 'reject' ? 'rejected' : 'edited', actor, previous, entry.status)
  return clone(entry)
}

export function reviewedSnapshot(store) {
  const state = ensureReviewedState(store)
  return {
    revision: state.revision,
    entries: state.entries.filter((entry) => entry.status === 'approved').map((entry) => ({ host: entry.host, categories: [...entry.categories] })).sort((left, right) => left.host.localeCompare(right.host)),
  }
}

export function getReviewedPolicyMetadata(store) {
  const state = ensureReviewedState(store)
  return { revision: state.revision, updated_at: state.updated_at }
}

export function recordReviewedPublication(store, status, errorClass = '', publishedRevision = ensureReviewedState(store).revision) {
  const state = ensureReviewedState(store)
  state.publication = { published_revision: status === 'published' ? publishedRevision : state.publication.published_revision, status, error_class: errorClass.slice(0, 64), updated_at: now() }
  return clone(state.publication)
}

export function reviewedList(store) {
  return clone(ensureReviewedState(store))
}
