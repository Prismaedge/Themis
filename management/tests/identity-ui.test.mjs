import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Sessions, Shadow AI, and Behavior render endpoint user identity', () => {
  assert.match(source('src/Sessions.tsx'), /session\.endpoint_user/)
  assert.match(source('src/Sessions.tsx'), /selected\.endpoint_user/)
  assert.match(source('src/views.tsx'), /record\.endpoint_user/)
  assert.match(source('src/views.tsx'), /risk\.endpoint_user/)
  assert.match(source('src/BehaviorHighlight.tsx'), /reference\.endpoint_user/)
  assert.match(source('src/types.ts'), /endpoint_user/)
})
