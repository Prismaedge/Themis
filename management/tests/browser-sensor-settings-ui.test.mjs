import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Management exposes fail-open and fail-closed browser settings', () => {
  const component = source('src/BrowserSensorSettings.tsx')
  assert.match(component, /name="inspection_failure_mode"/)
  assert.match(component, /Fail open/)
  assert.match(component, /Fail closed/)
  assert.match(component, /onUpdate/)
  assert.match(source('src/views.tsx'), /<BrowserSensorSettings/)
  assert.match(source('src/App.tsx'), /updateBrowserSensorSettings/)
})
