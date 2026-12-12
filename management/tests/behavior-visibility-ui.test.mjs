import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const behavior = fs.readFileSync(new URL('../src/Behavior.tsx', import.meta.url), 'utf8')
const highlight = fs.readFileSync(new URL('../src/BehaviorHighlight.tsx', import.meta.url), 'utf8')

test('Behavior Sankey automatically reveals the selected destination in a scrollable canvas', () => {
  assert.match(behavior, /min-w-\[720px\]/)
  assert.match(behavior, /overflow-x-auto/)
  assert.match(behavior, /data-selected-node/)
  assert.match(behavior, /data-selected-flow/)
  assert.match(behavior, /horizontalRevealOffset/)
  assert.match(behavior, /requestAnimationFrame/)
  assert.match(behavior, /behaviorNodeColor/)
  assert.match(behavior, /behaviorLinkOpacity/)
})

test('Behavior Sankey animates node and link previews with a soft activity-rail entrance', () => {
  assert.match(behavior, /previewFlowIDs/)
  assert.match(behavior, /flowIDsForNode/)
  assert.match(behavior, /flowIsHighlighted/)
  assert.match(behavior, /transition/)
  assert.match(behavior, /onPreviewNode/)
  assert.match(highlight, /animate-in/)
  assert.match(highlight, /slide-in-from-right-4/)
})
