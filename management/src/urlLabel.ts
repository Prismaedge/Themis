import type { ThemisEvent } from './types'

export type EventURLLabelState = 'present' | 'pending' | 'unavailable' | 'not_applicable' | 'not_collected' | 'legacy_unavailable'
export interface EventURLLabel {
  ids: string[]
  state: EventURLLabelState
  reason: string
  source: string
  observedAt?: string
}

export function selectEventURLLabel(event: ThemisEvent): EventURLLabel {
  const original = event.decision.destination_categories || []
  const originalUnknown = original.length === 1 && original[0] === 'unknown'
  if (original.length && !originalUnknown) return {
    ids: original, state: 'present', reason: '', source: 'destination categories', observedAt: event.occurred_at,
  }
  const label = event.url_label
  if (label?.status === 'classified') {
    const source = label.provider ? `${label.source} · ${label.provider}` : label.source
    return { ids: label.categories || [], state: 'present', reason: '', source, observedAt: label.completed_at || label.requested_at }
  }
  if (originalUnknown) return {
    ids: original, state: 'unavailable', reason: 'url_category_unknown', source: 'destination categories', observedAt: event.occurred_at,
  }
  if (!label) return {
    ids: [], state: event.decision.coverage.mediated ? 'not_collected' : 'legacy_unavailable',
    reason: event.decision.coverage.mediated ? 'url_categories_not_collected_for_mediated_flow' : 'url_categories_not_recorded', source: 'event producer',
  }
  const source = label.provider ? `${label.source} · ${label.provider}` : label.source
  const observedAt = label.completed_at || label.requested_at
  if (label.status === 'unknown') return { ids: ['unknown'], state: 'unavailable', reason: 'url_category_unknown', source, observedAt }
  return {
    ids: label.categories || [], state: label.status,
    reason: label.error_class || `url_label_${label.status}`, source, observedAt,
  }
}

export function eventURLLabelMessage(label: EventURLLabel, missing: string): string {
  if (label.reason === 'url_category_unknown') return 'Unknown — classification evidence insufficient'
  if (label.state === 'pending') return 'URL label lookup pending'
  if (label.state === 'unavailable') return 'URL label provider unavailable'
  if (label.state === 'not_applicable') return 'Not applicable for this destination'
  if (label.state === 'not_collected') return 'Not collected for mediated web/API flow'
  return missing
}
