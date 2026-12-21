import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const source = (name) => new URL(`../src/${name}`, import.meta.url)

test('Access Control and Secure Browsing share the grouped checkbox selector', async () => {
  const editor = await readFile(source('BrowserPolicyRules.tsx'), 'utf8')
  assert.match(editor, /import \{ UrlCategorySelect \}/)
  assert.match(editor, /capability !== 'dlp' && <UrlCategorySelect/)
  const selector = await readFile(source('UrlCategorySelect.tsx'), 'utf8')
  assert.match(selector, /type="checkbox"/)
  assert.match(selector, /aria-label=\{`URL category /)
  assert.match(selector, /type="search"/)
  assert.match(selector, /urlCategoryCatalog\.length/)
  assert.match(selector, /configured verdict provider must return selected IDs or supported aliases/)
})
