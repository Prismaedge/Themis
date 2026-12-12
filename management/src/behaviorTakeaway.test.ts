import test from 'node:test'
import assert from 'node:assert/strict'
import type { BehaviorFlow } from './types.ts'
import { dominantFlaggedFlow, formatKeyTakeaway } from './behaviorTakeaway.ts'

function flow(id: string, severity: BehaviorFlow['severity'], sessions: number, classification = 'Passwords and keys'): BehaviorFlow {
  return {
    id, intent: 'Developing software features', intent_origin: 'declared', intent_confidence: 1,
    classification, destination: 'Laptops', severity, session_count: sessions, event_count: sessions,
    last_seen: '2026-12-03T00:00:00Z', providers: ['Microsoft Copilot'], endpoints: ['WIN11-TEST'], users: [],
    session_refs: [], session_refs_truncated: false,
  }
}

test('dominant flagged flow prioritizes session count and excludes no-sensitive-data paths', () => {
  const expected = flow('high-most', 'high', 16)
  const flows = [
    flow('critical-empty', 'critical', 40, 'No sensitive data'),
    flow('critical-fewer', 'critical', 4),
    expected,
    flow('medium-more', 'medium', 30),
  ]
  assert.equal(dominantFlaggedFlow(flows)?.id, 'high-most')
  assert.equal(formatKeyTakeaway(expected), 'Most flagged sessions were about Developing software features, touched Passwords and keys and landed in Laptops.')
})

test('critical severity wins an equal-session tie and empty input has no takeaway', () => {
  const flows = [flow('high', 'high', 8), flow('critical', 'critical', 8)]
  assert.equal(dominantFlaggedFlow(flows)?.id, 'critical')
  assert.equal(dominantFlaggedFlow([]), undefined)
  assert.equal(formatKeyTakeaway(undefined), '')
})
