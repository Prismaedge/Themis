import test from 'node:test'
import assert from 'node:assert/strict'
import { defaultEntityMode, presidioCatalog } from './presidio_entities.mjs'
import { defaultPresidioSettings, getPresidioSettings } from './presidio_settings.mjs'

test('shared Presidio catalogue includes global and custom entities with safe defaults', () => {
  assert.ok(presidioCatalog.length >= 90)
  assert.equal(new Set(presidioCatalog.map((entity) => entity.name)).size, presidioCatalog.length)
  for (const name of ['DATE_TIME', 'LOCATION', 'PERSON', 'CREDIT_CARD', 'HKID', 'US_SSN', 'UK_NHS', 'IN_AADHAAR', 'AU_TFN']) {
    assert.ok(presidioCatalog.some((entity) => entity.name === name), `missing ${name}`)
  }
  assert.equal(defaultEntityMode('DATE_TIME'), 'balanced')
  assert.equal(defaultEntityMode('LOCATION'), 'balanced')
  assert.equal(defaultEntityMode('PERSON'), 'balanced')
  assert.equal(defaultEntityMode('HKID'), 'strict')
  assert.equal(defaultEntityMode('CREDIT_CARD'), 'strict')
  assert.equal(defaultEntityMode('FUTURE_CUSTOM_ENTITY'), 'strict')
})

test('legacy Presidio settings migrate with an empty entity override map', () => {
  const legacy = { contextual_mode: 'strict', person_mode: 'strict', minimum_score: 0.5, updated_at: '2026-01-01T00:00:00Z' }
  const migrated = getPresidioSettings({ presidio_settings: legacy })
  assert.deepEqual(migrated.entities, {})
  assert.equal(migrated.contextual_mode, 'strict')
  assert.equal(migrated.person_mode, 'strict')
  assert.equal(migrated.minimum_score, 0.5)
  assert.deepEqual(defaultPresidioSettings().entities, {})
})
