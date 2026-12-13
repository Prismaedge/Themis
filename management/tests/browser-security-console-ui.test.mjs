import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Browser Security console exposes documented scenario areas and real DLP actions', () => {
  const component = source('src/WebSecurityConsole.tsx')
  assert.match(component, /Access Control/)
  assert.match(component, /Secure Browsing/)
  assert.match(component, /Data Loss Prevention/)
  assert.match(component, /Event filtering/)
  assert.match(component, /Enable Ask with justification/)
  assert.match(component, /Enable Prevent/)
  assert.match(component, /uploadAction\('warn'\)/)
  assert.match(component, /uploadAction\('block'\)/)
  assert.match(component, /onEvent\(event\)/)
  assert.match(component, /Decision API ready/)
  assert.match(component, /password-field sensor is still required/)
  assert.match(component, /verified reputation provider is still required/)
  assert.match(component, /navigation adapter is still required/)
  assert.match(source('src/App.tsx'), /<WebSecurityConsole/)
  assert.match(source('src/App.tsx'), /Browser Security/)
})
