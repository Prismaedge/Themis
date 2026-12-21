import test from 'node:test'
import assert from 'node:assert/strict'
import { categoriesForSelection, urlCategoryCatalog, urlCategoryGroups } from './urlCategoryCatalog.ts'

test('canonical URL catalog contains 60 unique grouped labels', () => {
  assert.equal(urlCategoryCatalog.length, 60)
  assert.equal(new Set(urlCategoryCatalog.map((item) => item.id)).size, 60)
  for (const item of urlCategoryCatalog) {
    assert.match(item.id, /^[a-z][a-z0-9_]{1,63}$/)
    assert.ok(urlCategoryGroups.includes(item.group as typeof urlCategoryGroups[number]))
    assert.ok(item.label && item.description)
  }
})

test('required security and content labels are selectable', () => {
  const ids = new Set(urlCategoryCatalog.map((item) => item.id))
  for (const id of ['gambling', 'adult_content', 'phishing', 'malicious', 'malware', 'low_reputation', 'risky', 'suspicious', 'ai_tools', 'file_sharing', 'online_storage', 'unknown']) assert.ok(ids.has(id), `missing ${id}`)
})

test('existing custom provider values are preserved once without duplicating canonical selections', () => {
  const items = categoriesForSelection(['Gambling', 'provider_custom', 'gambling', 'provider_custom'])
  assert.equal(items.length, urlCategoryCatalog.length + 1)
  const custom = items.at(-1)
  assert.equal(custom.id, 'provider_custom')
  assert.equal(custom.group, 'Custom / provider-specific')
})
