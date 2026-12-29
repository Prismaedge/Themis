import test from 'node:test'
import assert from 'node:assert/strict'
import { browserEventMetadata } from './browserEventMetadata.ts'
import type { ThemisEvent } from './types'

function event(categories?: string[]): ThemisEvent {
  return { event_id: 'evt-1', endpoint_id: 'NGHKPC1002', occurred_at: '2026-12-25T00:00:00Z', decision: { id: 'flow-1', session_id: 'session-1', verdict: 'block', transport: 'http', direction: 'outbound', created_at: '2026-12-25T00:00:00Z', host: 'bet.hkjc.com', ...(categories ? { destination_categories: categories } : {}), attribution: { provider: 'Browser Security', channel: 'web_access', evidence: 'native_navigation_policy', confidence: 1, shadow_ai: false }, findings: [], coverage: { mediated: false, content_inspected: false } } }
}

test('provider labels use catalog labels and retain canonical IDs', () => {
  const meta = browserEventMetadata(event(['gambling', 'adult_content', 'provider_custom']), [])
  assert.equal(meta.urlLabel, 'Gambling, Adult content, provider_custom')
  assert.deepEqual(meta.urlLabels, ['Gambling', 'Adult content', 'provider_custom'])
  assert.deepEqual(meta.urlLabelIDs, ['gambling', 'adult_content', 'provider_custom'])
})

test('verified unknown is distinct from legacy missing data', () => {
  assert.equal(browserEventMetadata(event(['unknown']), []).urlLabel, 'Unknown')
  assert.equal(browserEventMetadata(event(), []).urlLabel, 'Not exported')
  assert.equal(browserEventMetadata(event([]), []).urlLabel, 'Not exported')
})

test('asynchronous enrichment supplies table labels and pending text', () => {
  const enriched = event()
  enriched.decision.coverage.mediated = true
  enriched.url_label = { schema_version: 'themis.url_label_enrichment.v1', status: 'classified', categories: ['business'], source: 'management_async_enrichment', requested_at: '2026-12-29T00:00:00Z', attempts: 1, error_class: '' }
  assert.equal(browserEventMetadata(enriched, []).urlLabel, 'Business')
  assert.deepEqual(browserEventMetadata(enriched, []).urlLabelIDs, ['business'])
  enriched.url_label = { ...enriched.url_label, status: 'pending', categories: [] }
  assert.equal(browserEventMetadata(enriched, []).urlLabel, 'URL label lookup pending')
})

test('matched policy categories are not used as a fallback', () => {
  const policies = [{ id: 'gambling-block', name: 'Policy label only', risk_categories: ['gambling'] }] as never[]
  assert.equal(browserEventMetadata(event(), policies).urlLabel, 'Not exported')
})
