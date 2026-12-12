import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { normalizeTheme, resolvedColorScheme } from '../src/theme.ts'

const css = fs.readFileSync(new URL('../src/index.css', import.meta.url), 'utf8')
const flow = fs.readFileSync(new URL('../src/behaviorTakeaway.ts', import.meta.url), 'utf8')

test('adaptive graphite and cyan tokens exist for light and dark modes', () => {
  assert.match(css, /#0f172a/i)
  assert.match(css, /#020617/i)
  assert.match(css, /#0e7490/i)
  assert.match(css, /#22d3ee/i)
  assert.match(css, /#f7f9fc/i)
  assert.match(css, /#0b1220/i)
  assert.match(css, /data-theme='system'/i)
  assert.match(css, /data-theme='dark'/i)
})

test('severity colors use theme variables instead of brand maroon', () => {
  assert.match(flow, /critical:\s*'var\(--severity-critical\)'/)
  assert.match(flow, /high:\s*'var\(--severity-high\)'/)
  assert.match(flow, /medium:\s*'var\(--severity-medium\)'/)
  assert.doesNotMatch(flow, /#ea4e14/i)
})

test('theme preferences normalize safely and resolve system mode', () => {
  assert.equal(normalizeTheme('system'), 'system')
  assert.equal(normalizeTheme('light'), 'light')
  assert.equal(normalizeTheme('dark'), 'dark')
  assert.equal(normalizeTheme('invalid'), 'system')
  assert.equal(normalizeTheme(null), 'system')
  assert.equal(resolvedColorScheme('system', true), 'dark')
  assert.equal(resolvedColorScheme('system', false), 'light')
  assert.equal(resolvedColorScheme('light', true), 'light')
  assert.equal(resolvedColorScheme('dark', false), 'dark')
})
