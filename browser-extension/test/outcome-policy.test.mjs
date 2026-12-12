import test from 'node:test'
import assert from 'node:assert/strict'
import { normalizeFileOutcome, policyFromDecision } from '../src/outcome-policy.js'

test('native outage follows cached fail-closed block policy', () => {
  const result = normalizeFileOutcome({ status: 'unavailable', reason_code: 'agent_unavailable' }, { action: 'block', failure_mode: 'fail_closed' })
  assert.equal(result.decision.action, 'block')
  assert.equal(result.decision.reason_code, 'agent_unavailable')
})

test('native outage fails open only under cached fail-open policy', () => {
  const result = normalizeFileOutcome({ status: 'unavailable', reason_code: 'agent_unavailable' }, { action: 'block', failure_mode: 'fail_open' })
  assert.equal(result.decision, undefined)
  assert.equal(result.status, 'unavailable')
})

test('audit never blocks during an outage', () => {
  const result = normalizeFileOutcome({ status: 'unavailable', reason_code: 'agent_unavailable' }, { action: 'observe', failure_mode: 'fail_closed' })
  assert.equal(result.decision, undefined)
})

test('only signed decision metadata updates the cached policy', () => {
  assert.deepEqual(policyFromDecision({ policy_action: 'block', fail_closed: true }), { action: 'block', failure_mode: 'fail_closed' })
  assert.equal(policyFromDecision({ policy_action: 'invalid', fail_closed: true }), null)
})

test('warn and off policy actions are recognized without changing failure handling', () => {
  assert.deepEqual(policyFromDecision({ policy_action: 'warn', fail_closed: false }), { action: 'warn', failure_mode: 'fail_open' })
  assert.deepEqual(policyFromDecision({ policy_action: 'off', fail_closed: false }), { action: 'off', failure_mode: 'fail_open' })
  const result = normalizeFileOutcome({ status: 'unavailable', reason_code: 'agent_unavailable' }, { action: 'warn', failure_mode: 'fail_closed' })
  assert.equal(result.decision, undefined, 'cached warn policy must never block an outage on its own')
})
