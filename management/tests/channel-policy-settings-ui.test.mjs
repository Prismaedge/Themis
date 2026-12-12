import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Management exposes signed Audit Warn Block Off channel controls', () => {
  const component = source('src/ChannelPolicySettings.tsx')
  assert.match(component, /Audit/)
  assert.match(component, /Warn/)
  assert.match(component, /Block/)
  assert.match(component, /Off/)
  assert.match(component, /override_allowed/)
  assert.match(component, /override_reason_required/)
  assert.match(source('src/types.ts'), /channel_policies: ChannelPolicy\[\]/)
  assert.match(source('src/api.ts'), /updateChannelPolicy/)
  assert.match(source('src/views.tsx'), /<ChannelPolicySettings/)
  assert.match(source('src/App.tsx'), /api\.updateChannelPolicy/)
})
