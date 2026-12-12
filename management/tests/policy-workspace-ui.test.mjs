import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Firewall policies use task-based DLP workspaces instead of one stacked page', () => {
  const view = source('src/views.tsx')
  for (const label of ['Policy rules', 'Data dictionaries', 'Sensors', 'Connection profiles', 'Detection engines']) {
    assert.ok(view.includes(label), `missing workspace: ${label}`)
  }
  assert.match(view, /role="tablist"/)
  assert.match(view, /New DLP rule/)
  assert.match(view, /<DlpRuleDialog/)
  assert.match(view, /<BrowserSensorSettings/)
  assert.match(view, /<ConnectionProfiles/)
  assert.match(view, /<GuardrailModelSettings/)
  assert.match(view, /<PresidioAdvancedSettings/)
})

test('New DLP rule flow posts signed channel-policy input and handles failure', () => {
  const dialog = source('src/DlpRuleDialog.tsx')
  assert.match(dialog, /role="dialog"/)
  assert.match(dialog, /Rule name/)
  assert.match(dialog, /Enforcement action/)
  assert.match(dialog, /Data categories \/ entities/)
  assert.match(dialog, /await onCreate/)
  assert.match(dialog, /role="alert"/)
  assert.match(source('src/api.ts'), /createChannelPolicy[\s\S]*method: 'POST'/)
  assert.match(source('src/App.tsx'), /api\.createChannelPolicy/)
  assert.match(source('server/index.mjs'), /req\.method === 'POST' && url\.pathname === '\/api\/channel-policies'/)
})
