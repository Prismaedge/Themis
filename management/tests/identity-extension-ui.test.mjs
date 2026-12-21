import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Identity Access and Extensions are reachable management workspaces', () => {
  const app = source('src/App.tsx')
  assert.match(app, /id: 'settings-identity', label: 'Identity & Access'/)
  assert.match(app, /id: 'extensions', label: 'Extensions'/)
  assert.match(app, /identity=\{data.identity_access\}/)
  assert.match(app, /governance=\{data.extension_governance\}/)
  const identity = source('src/IdentityAccess.tsx')
  for (const label of ['Directory users', 'Groups', 'Managed applications', 'Organization identifiers']) assert.ok(identity.includes(label), `missing identity control: ${label}`)
  assert.doesNotMatch(identity, /external IdP synchronization is (?:enabled|supported)/i)
})

test('directory groups and managed applications feed browser rule selectors', () => {
  const rules = source('src/BrowserPolicyRules.tsx')
  assert.match(rules, /identity: IdentityAccess/)
  assert.match(rules, /identity\.groups\.map/)
  assert.match(rules, /identity\.managed_applications\.filter/)
  assert.match(rules, /applications\.map/)
  const draft = source('src/browserPolicyDraft.ts')
  assert.match(draft, /endpoint_group_ids: draft\.source === 'selected'/)
  assert.match(draft, /managed_application_ids: managedApplicationIds/)
  const console = source('src/WebSecurityConsole.tsx')
  assert.match(console, /const ruleProps = \{ policies, objects, identity,/)
})

test('extension governance exposes package health and local Allow Disable semantics only', () => {
  const view = source('src/ExtensionGovernance.tsx')
  for (const marker of ['Themis Browser Sensor', 'Observation summary', 'Extension enforcement rules', 'Native observation health']) assert.ok(view.includes(marker), `missing extension workspace: ${marker}`)
  assert.match(view, /channel: 'browser_extension'/)
  assert.match(view, /extension_ids:/)
  assert.match(view, /Disable blocks native inspection without uninstalling the extension/)
  assert.match(view, /Third-party extension inventory and ratings are not collected/)
  assert.doesNotMatch(view, /console-login RBAC/i)
  const duplicate = source('src/BrowserObjects.tsx')
  assert.match(duplicate, /Duplicate/)
})
