import { reviewedList } from './reviewed_url_classifications.mjs'
import { normalizePublicLabelHost } from './url_label_enrichment_state.mjs'

export function projectReviewedURLLabel(event, store) {
  const original = event?.decision?.destination_categories || []
  if (original.length !== 1 || original[0] !== 'unknown') return event
  const reviewed = reviewedList(store)
  const publishedRevision = reviewed.publication.published_revision
  if (!Number.isInteger(publishedRevision) || publishedRevision < 1) return event
  const host = normalizePublicLabelHost(event?.decision?.host)
  const entry = reviewed.entries.find((item) => item.status === 'approved' && item.host === host && item.revision <= publishedRevision)
  if (!entry) return event
  return {
    ...event,
    url_label: {
      schema_version: 'themis.url_label_enrichment.v1', status: 'classified', categories: [...entry.categories],
      provider: 'themis-reviewed', provider_version: String(publishedRevision), source: 'management_reviewed_registry',
      requested_at: '', observed_at: entry.updated_at, completed_at: entry.updated_at, attempts: 0, error_class: '',
    },
  }
}
