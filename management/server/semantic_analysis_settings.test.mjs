import test from 'node:test'
import assert from 'node:assert/strict'
import { getSemanticAnalysisSettings, updateSemanticAnalysisSettings } from './semantic_analysis_settings.mjs'

test('semantic analysis policy defaults to disabled and validates canary scope', () => {
  const store = {}
  const defaults = getSemanticAnalysisSettings(store)
  assert.equal(defaults.enabled, false)
  assert.equal(defaults.content_mode, 'redacted')
  assert.deepEqual(defaults.engines, ['presidio', 'ai_guardrail'])
  const updated = updateSemanticAnalysisSettings(store, { enabled: true, endpoint_ids: ['NGHKPC1002'], retention_seconds: 120 })
  assert.equal(updated.enabled, true)
  assert.deepEqual(updated.endpoint_ids, ['NGHKPC1002'])
  assert.equal(updated.retention_seconds, 120)
  assert.ok(updated.updated_at)
  assert.throws(() => updateSemanticAnalysisSettings(store, { content_mode: 'raw' }), /redacted/)
  assert.throws(() => updateSemanticAnalysisSettings(store, { endpoint_ids: ['invalid endpoint'] }), /endpoint scope/)
  assert.throws(() => updateSemanticAnalysisSettings(store, { engines: ['unknown'] }), /analyzers/)
})
