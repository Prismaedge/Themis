import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = fs.readFileSync(new URL('../src/BrowserObjects.tsx', import.meta.url), 'utf8')
const catalog = fs.readFileSync(new URL('../src/DataTypeCatalog.tsx', import.meta.url), 'utf8')
const model = fs.readFileSync(new URL('../server/browser_objects.mjs', import.meta.url), 'utf8')
const types = fs.readFileSync(new URL('../src/types.ts', import.meta.url), 'utf8')

test('built-in data types expose an editable duplicate flow while preserving the catalog', () => {
  assert.match(catalog, /Duplicate \$\{active.name\}/)
  assert.match(source, /openDuplicate/)
  assert.match(source, /setName\(`\$\{item.name\} Copy`\)/)
  assert.match(source, /setSourceId\(item.id\)/)
  assert.match(source, /setEditing\(null\)/)
  assert.match(source, /The shared built-in object remains unchanged/)
  assert.match(source, /Description/)
  assert.match(source, /Copy of \$\{item.source_id\}/)
  assert.match(source, /const immutable = 'custom' in item && !item.custom/)
  assert.match(model, /source_id: sourceID/)
  assert.match(model, /description: safeText/)
  assert.match(types, /source_id: string/)
})

test('duplicate and edited data types use existing save and reference-safe delete operations', () => {
  assert.match(source, /await onSave\(kind, input, editing\?\.id\)/)
  assert.match(source, /source_id: sourceId/)
  assert.match(source, /input.description = description.trim\(\)/)
  assert.match(catalog, /Predefined entries are shared and read-only/)
  assert.match(source, /used.length > 0/)
  assert.match(source, /Remove policy references before deletion/)
})
