import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('browser sensor settings include an endpoint canary selector without changing global defaults', () => {
  const component = source('src/BrowserSensorSettings.tsx')
  assert.match(component, /navigation_enforcement_endpoint_ids/)
  assert.match(component, /Search endpoints/)
  assert.match(component, /Canary endpoints/)
  assert.match(component, /endpoints\.map|filteredEndpoints\.map/)
  assert.match(source('src/Settings.tsx'), /endpoints=\{endpoints\}/)
  assert.match(source('src/App.tsx'), /endpoints=\{data\.endpoints\}/)
})

test('Management exposes fail-open and fail-closed browser settings', () => {
  const component = source('src/BrowserSensorSettings.tsx')
  assert.match(component, /name="inspection_failure_mode"/)
  assert.match(component, /Fail open/)
  assert.match(component, /Fail closed/)
  assert.match(component, /onUpdate/)
  assert.match(source('src/views.tsx'), /<BrowserSensorSettings/)
  assert.match(source('src/App.tsx'), /updateBrowserSensorSettings/)
})
