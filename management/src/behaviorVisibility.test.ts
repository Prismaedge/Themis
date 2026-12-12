import test from 'node:test'
import assert from 'node:assert/strict'
import { behaviorLinkOpacity, behaviorNodeColor, flowIDsForNode, flowIsHighlighted, horizontalRevealOffset } from './behaviorVisibility.ts'

test('selected destination beyond the right edge receives a positive reveal offset', () => {
  assert.equal(horizontalRevealOffset({ left: 100, right: 500 }, { left: 460, right: 590 }), 90)
})

test('selected destination beyond the left edge receives a negative reveal offset', () => {
  assert.equal(horizontalRevealOffset({ left: 100, right: 500 }, { left: 40, right: 180 }), -60)
})

test('visible selections do not scroll and empty ranges are inert', () => {
  assert.equal(horizontalRevealOffset({ left: 100, right: 500 }, { left: 120, right: 480 }), 0)
  assert.equal(horizontalRevealOffset({ left: 100, right: 500 }, { left: 100, right: 100 }), 0)
})

test('all three Sankey stages use grey nodes with brighter selected bars', () => {
  assert.equal(behaviorNodeColor(false), '#64748b')
  assert.equal(behaviorNodeColor(true), '#cbd5e1')
  assert.notEqual(behaviorNodeColor(true), '#0f766e')
})

test('unselected flows fade only while another path is selected', () => {
  assert.equal(behaviorLinkOpacity(false, false), 0.38)
  assert.equal(behaviorLinkOpacity(false, true), 0.14)
  assert.equal(behaviorLinkOpacity(true, true), 0.82)
})

test('node preview selects only flows touching that stage and value', () => {
  const flows = [
    { id: 'one', intent: 'Develop software', classification: 'Keys', destination: 'Laptops' },
    { id: 'two', intent: 'Review alerts', classification: 'Keys', destination: 'Approved systems' },
    { id: 'three', intent: 'Develop software', classification: 'Personal data', destination: 'Laptops' },
  ]
  assert.deepEqual(flowIDsForNode(flows, 'classification', 'Keys'), ['one', 'two'])
  assert.deepEqual(flowIDsForNode(flows, 'destination', 'Laptops'), ['one', 'three'])
  assert.deepEqual(flowIDsForNode(flows, 'intent', 'Missing'), [])
})

test('link emphasis combines selected and previewed paths without false matches', () => {
  assert.equal(flowIsHighlighted(['one'], '', []), false)
  assert.equal(flowIsHighlighted(['one'], 'one', []), true)
  assert.equal(flowIsHighlighted(['one', 'two'], '', ['two']), true)
  assert.equal(flowIsHighlighted(['one'], '', ['three']), false)
})
