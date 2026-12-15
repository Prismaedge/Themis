import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('AI Security replaces Firewall policies with collapsible Policy Objects and Settings', () => {
  const app = source('src/App.tsx')
  assert.doesNotMatch(app, /id: 'policies'/)
  assert.doesNotMatch(app, /activeView === 'policies'/)
  assert.doesNotMatch(app, /Firewall policies/)
  for (const group of ["renderNavGroup('Policy'", "renderNavGroup('Objects'", "renderNavGroup('Settings'"]) assert.ok(app.includes(group), `missing group: ${group}`)
  assert.match(app, /aria-expanded=\{open\}/)
  assert.match(app, /settings-general/)
  assert.match(app, /settings-applications/)
  assert.match(app, /GeneralSettings/)
  assert.match(app, /ConnectionProfiles/)
})

test('General settings preserve detection engines sensors and core detection controls', () => {
  const settings = source('src/Settings.tsx')
  assert.match(settings, /General detection settings/)
  assert.match(settings, /<GuardrailModelSettings/)
  assert.match(settings, /<PresidioAdvancedSettings/)
  assert.match(settings, /<BrowserSensorSettings/)
  assert.match(settings, /Core detection policies/)
  assert.match(settings, /onUpdate\(policy.id/)
  const overview = source('src/views.tsx')
  assert.match(overview, /onNavigate\('settings-general'\)/)
  assert.match(overview, /Manage detection settings/)
  assert.doesNotMatch(overview, /onNavigate\('policies'\)/)
})

test('Managed applications reuse signed GenAI connection profiles', () => {
  const views = source('src/views.tsx')
  assert.match(views, /export function ConnectionProfiles/)
  assert.match(views, /title="Managed applications"/)
  assert.match(views, /provider-specific HTTPS inspection scope/)
  assert.match(views, /profile.provider/)
  const app = source('src/App.tsx')
  assert.match(app, /Gemini, Copilot, and other GenAI application connection profiles/)
  assert.match(app, /profiles=\{data.connection_profiles\}/)
})
