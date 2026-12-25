import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Browser Security menu exposes policy, object, and event destinations', () => {
  const app = source('src/App.tsx')
  for (const label of ['Events', 'Access Control', 'Secure Browsing', 'Data Loss Prevention', 'Internal Assets', 'File Profiles', 'Data Types']) {
    assert.ok(app.includes(label), `missing menu object: ${label}`)
  }
  assert.match(app, /browserSections\[activeView\]/)
  assert.match(app, /objects=\{data\.browser_objects\}/)
  assert.match(app, /<WebSecurityConsole/)
  assert.match(source('src/types.ts'), /browser_objects: BrowserObjects/)
})

test('Browser Security console combines full rule workspaces with documented scenarios', () => {
  const component = source('src/WebSecurityConsole.tsx')
  assert.match(component, /<BrowserPolicyRules/)
  assert.match(component, /<BrowserObjectsView/)
  assert.match(component, /<BrowserEvents/)
  assert.match(component, /Enable Ask with justification/)
  assert.match(component, /Enable Prevent/)
  assert.match(component, /Local verifier implemented/)
  assert.match(component, /agent—not the web page—fetches and caches verdicts/)
  assert.match(component, /signed navigation rollout control is default-off/)
  assert.match(component, /Per-rule logging is configurable/)
})

test('rule workspace provides screenshot-style create, edit, clone, move, and delete functions', () => {
  const component = source('src/BrowserPolicyRules.tsx')
  for (const label of ['Create new', 'Clone above', 'Clone below', 'Move rule up', 'Move rule down', 'Delete', 'Rule Type', 'Event Type', 'Source', 'Destination', 'Data Types', 'Action', 'Logging', 'Comments']) {
    assert.ok(component.includes(label), `missing rule control: ${label}`)
  }
  assert.match(component, /await onCreate/)
  assert.match(component, /await onUpdate/)
  assert.match(component, /onClone\(current\.id/)
  assert.match(component, /onMove\(current\.id/)
  assert.match(component, /onDelete\(current\.id/)
  assert.match(component, /UrlCategorySelect/)
  assert.match(component, /logging_enabled: event.target.value === 'enabled'/)
})

test('object manager and event console expose real CRUD, filtering, and safe export', () => {
  const objects = source('src/BrowserObjects.tsx')
  assert.match(objects, /await onSave/)
  assert.match(objects, /await onDelete/)
  assert.match(objects, /Include all subdomains/)
  assert.match(objects, /Used in Policies/)
  assert.match(objects, /Existing detector categories/)
  const events = source('src/BrowserEvents.tsx')
  for (const label of ['Capability', 'Event type', 'Action', 'User / endpoint', 'Resource', 'URL Label', 'Rule Name', 'Data Types', 'Time', 'Export CSV']) {
    assert.ok(events.includes(label), `missing event control: ${label}`)
  }
  assert.equal(events.split("'Resource', 'URL Label', 'Description'").length - 1, 2, 'table and CSV must place URL Label after Resource')
  assert.match(events, /meta\.urlLabel.*meta\.urlLabelIDs/)
  assert.match(events, /raw prompts, matched values, and file contents are never included/)
  assert.match(source('src/api.ts'), /saveBrowserObject/)
  assert.match(source('server/index.mjs'), /browser-object/)
})
