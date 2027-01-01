import test from 'node:test'
import assert from 'node:assert/strict'
import { selectEventURLLabel } from './urlLabel.ts'
import type { ThemisEvent, UrlLabelEnrichment } from './types'

function event(label?: UrlLabelEnrichment, mediated = true): ThemisEvent {
  return {
    event_id: 'evt-label', endpoint_id: 'WIN11-TEST', occurred_at: '2026-12-29T00:00:00Z',
    decision: { coverage: { mediated, content_inspected: false } },
    ...(label ? { url_label: label } : {}),
  } as ThemisEvent
}

function label(status: UrlLabelEnrichment['status'], categories: string[] = []): UrlLabelEnrichment {
  return {
    schema_version: 'themis.url_label_enrichment.v1', status, categories, provider: 'test-provider', provider_version: 'v1',
    source: 'management_async_enrichment', requested_at: '2026-12-29T00:00:00Z', observed_at: '', completed_at: '', attempts: 0, error_class: '',
  }
}

test('original categories win over asynchronous enrichment', () => {
  const value = event(label('classified', ['business']), false)
  value.decision.destination_categories = ['adult_content']
  assert.deepEqual(selectEventURLLabel(value).ids, ['adult_content'])
  assert.equal(selectEventURLLabel(value).source, 'destination categories')
})

test('provider-confirmed reviewed labels supersede only original unknown categories', () => {
  const value = event(label('classified', ['ai_tools']), false)
  value.decision.destination_categories = ['unknown']
  value.url_label = { ...value.url_label!, source: 'management_reviewed_registry' }
  const selected = selectEventURLLabel(value)
  assert.deepEqual(selected.ids, ['ai_tools'])
  assert.equal(selected.state, 'present')
  assert.match(selected.source, /management_reviewed_registry/)
  assert.deepEqual(value.decision.destination_categories, ['unknown'])
  const withoutProjection = event(undefined, false)
  withoutProjection.decision.destination_categories = ['unknown']
  assert.equal(selectEventURLLabel(withoutProjection).state, 'unavailable')
})

test('pending, classified, unknown, unavailable, and not-applicable states are explicit', () => {
  assert.equal(selectEventURLLabel(event(label('pending'))).state, 'pending')
  assert.deepEqual(selectEventURLLabel(event(label('classified', ['business']))).ids, ['business'])
  const unknown = selectEventURLLabel(event(label('unknown', ['unknown'])))
  assert.equal(unknown.state, 'unavailable')
  assert.equal(unknown.reason, 'url_category_unknown')
  assert.equal(selectEventURLLabel(event(label('unavailable'))).state, 'unavailable')
  assert.equal(selectEventURLLabel(event(label('not_applicable'))).state, 'not_applicable')
})

test('legacy mediated and non-mediated missing states remain distinct', () => {
  assert.equal(selectEventURLLabel(event()).state, 'not_collected')
  assert.equal(selectEventURLLabel(event(undefined, false)).state, 'legacy_unavailable')
})
