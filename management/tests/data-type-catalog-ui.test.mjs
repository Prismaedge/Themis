import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const catalog = fs.readFileSync(new URL('../src/DataTypeCatalog.tsx', import.meta.url), 'utf8')
const objects = fs.readFileSync(new URL('../src/BrowserObjects.tsx', import.meta.url), 'utf8')
const rules = fs.readFileSync(new URL('../src/BrowserPolicyRules.tsx', import.meta.url), 'utf8')

test('data type manager exposes searchable category and geography trees with details', () => {
  assert.match(catalog, /buildDataTypeSections/)
  assert.match(catalog, /Personal information/)
  assert.match(catalog, /item\.geography/)
  assert.match(catalog, /item\.subcategory/)
  assert.match(catalog, /Filter by geography/)
  assert.match(catalog, /Filter by category/)
  assert.match(catalog, /Filter by detection engine/)
  assert.match(catalog, /Expand all/)
  assert.match(catalog, /Collapse all/)
  assert.match(catalog, /Detector categories/)
  assert.match(catalog, /Where used/)
  assert.match(objects, /DataTypeCatalogBrowser/)
})

test('DLP policies use hierarchical individual and group selection', () => {
  assert.match(catalog, /DataTypeMultiSelect/)
  assert.match(catalog, /Select all \$\{section.label\}/)
  assert.match(catalog, /Select all \$\{section.label\} \$\{group.label\}/)
  assert.match(catalog, /toggleItems/)
  assert.match(catalog, /selectedIds\.length/)
  assert.match(catalog, /Clear selection/)
  assert.match(rules, /<DataTypeMultiSelect items=\{objects\.data_types\}/)
  assert.match(rules, /data_type_ids\}/)
})

test('selected rows and detector codes use theme-aware accent colors', () => {
  assert.doesNotMatch(catalog, /text-teal-100/)
  assert.doesNotMatch(catalog, /bg-\[#08121a\]/)
  assert.match(catalog, /bg-teal-300\/10 text-teal-200/)
  assert.match(catalog, /border-slate-700 bg-teal-300\/10/)
})

test('catalog preserves read-only predefined entries and editable custom copies', () => {
  assert.match(catalog, /Predefined entries are shared and read-only/)
  assert.match(catalog, /Duplicate \$\{active.name\}/)
  assert.match(catalog, /immutable \|\| used\.length > 0/)
  assert.match(catalog, /Create an editable custom copy/)
})
