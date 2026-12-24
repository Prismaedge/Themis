import { randomUUID } from 'node:crypto'
import { canonicalReviewedCategories } from './reviewed_url_validation.mjs'

const maximumEntries = 500, maximumAudit = 1500, maximumExportBytes = 4 * 1024 * 1024
const clone = (value) => structuredClone(value)
const iso = () => new Date().toISOString()

function failure(message, statusCode = 400) {
  return Object.assign(new Error(message), { statusCode })
}

function ensure(store) {
  const current = store.ai_training_feedback ||= {}
  current.schema_version ||= 1
  current.revision ||= 0
  current.dataset_revision ||= 0
  current.entries ||= []
  current.audit ||= []
  return current
}

function rationale(value) {
  if (typeof value !== 'string' || value.length > 500 || Buffer.byteLength(value, 'utf8') > 2000 || /[\x00\r\n]/.test(value)) throw failure('invalid feedback rationale')
  const normalized = value.trim()
  if (!normalized) throw failure('feedback rationale is required')
  return normalized
}

function categories(value) {
  return canonicalReviewedCategories(value).sort()
}

function same(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index])
}

function appendAudit(state, entry, action, actor, fromStatus, timestamp) {
  if (state.audit.length >= maximumAudit) throw failure('AI feedback audit capacity exceeded', 413)
  state.audit.push({ id: randomUUID(), feedback_id: entry.id, host: entry.host, action, actor, from_status: fromStatus, to_status: entry.status, revision: state.revision, dataset_revision: state.dataset_revision, occurred_at: timestamp })
}

export function submitAIFeedback(store, input, actor = 'management-admin', clock = iso) {
  const state = ensure(store)
  if (state.entries.length >= maximumEntries || state.audit.length >= maximumAudit) throw failure('AI feedback registry capacity exceeded', 413)
  const source = store.reviewed_url_classifications?.entries?.find((entry) => entry.id === input?.source_entry_id)
  if (!source) throw failure('reviewed source classification not found', 404)
  const corrected = categories(input?.corrected_categories), why = rationale(input?.rationale), previous = categories(source.categories)
  if (state.entries.some((entry) => ['pending', 'approved'].includes(entry.status) && entry.source_entry_id === source.id && entry.source_revision === source.revision && same(entry.corrected_categories, corrected) && entry.rationale === why)) throw failure('duplicate active AI feedback', 409)
  state.revision += 1
  const timestamp = clock()
  const entry = { id: `tf-${randomUUID()}`, schema_version: 1, taxonomy_version: 'themis-url-taxonomy-v1', source_entry_id: source.id, source_revision: source.revision, host: source.host, previous_categories: previous, corrected_categories: corrected, feedback_kind: same(previous, corrected) ? 'confirmation' : 'correction', rationale: why, status: 'pending', actor, created_at: timestamp, updated_at: timestamp, created_revision: state.revision, decision_revision: 0, decision_actor: '', decided_at: '' }
  state.entries.push(entry)
  appendAudit(state, entry, 'submitted', actor, 'new', timestamp)
  return clone(entry)
}

export function changeAIFeedback(store, id, action, actor = 'management-admin', clock = iso) {
  const state = ensure(store), entry = state.entries.find((item) => item.id === id)
  if (!entry) throw failure('AI feedback not found', 404)
  if (!['approve', 'reject', 'revoke'].includes(action)) throw failure('invalid AI feedback action')
  const expected = action === 'revoke' ? 'approved' : 'pending'
  if (entry.status !== expected) throw failure(`only ${expected} feedback can be ${action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'revoked'}`, 409)
  if (state.audit.length >= maximumAudit) throw failure('AI feedback audit capacity exceeded', 413)
  const previous = entry.status, timestamp = clock()
  state.revision += 1
  entry.status = action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'revoked'
  if (action === 'approve' || action === 'revoke') state.dataset_revision += 1
  entry.updated_at = timestamp
  entry.decision_revision = state.revision
  entry.decision_actor = actor
  entry.decided_at = timestamp
  appendAudit(state, entry, action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'revoked', actor, previous, timestamp)
  return clone(entry)
}

export function listAIFeedback(store) {
  const state = ensure(store)
  return clone({ schema_version: state.schema_version, revision: state.revision, dataset_revision: state.dataset_revision, entries: state.entries })
}

export function auditAIFeedback(store, limit = 500) {
  return clone(ensure(store).audit.slice(-limit).reverse())
}

export function exportAIFeedback(store, clock = iso) {
  const state = ensure(store), approved = state.entries.filter((entry) => entry.status === 'approved').sort((left, right) => left.created_at.localeCompare(right.created_at) || left.id.localeCompare(right.id))
  const header = { record_type: 'dataset_header', schema_version: 1, taxonomy_version: 'themis-url-taxonomy-v1', dataset_revision: state.dataset_revision, exported_at: clock(), record_count: approved.length, training_use: 'offline_evaluation_or_fine_tuning_after_separate_governance' }
  const records = approved.map((entry) => ({ record_type: 'url_category_feedback', feedback_id: entry.id, host: entry.host, previous_categories: entry.previous_categories, corrected_categories: entry.corrected_categories, feedback_kind: entry.feedback_kind, rationale: entry.rationale, source_entry_id: entry.source_entry_id, source_revision: entry.source_revision, approved_by: entry.decision_actor, approved_at: entry.decided_at, created_revision: entry.created_revision, decision_revision: entry.decision_revision }))
  const body = `${[header, ...records].map((record) => JSON.stringify(record)).join('\n')}\n`
  if (Buffer.byteLength(body, 'utf8') > maximumExportBytes) throw failure('AI feedback export exceeds 4 MiB', 413)
  return { body, dataset_revision: state.dataset_revision, record_count: approved.length }
}
