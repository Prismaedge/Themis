export function policyFromDecision(decision) {
  if (!['block', 'observe', 'redact', 'warn', 'off'].includes(decision?.policy_action)) return null
  return { action: decision.policy_action, failure_mode: decision.fail_closed ? 'fail_closed' : 'fail_open' }
}

export function normalizeFileOutcome(response, policy) {
  if (response?.decision || response?.status === 'observed') return response
  if (policy?.action === 'block' && policy?.failure_mode === 'fail_closed') {
    return {
      ...response,
      decision: { action: 'block', reason_code: response?.reason_code || 'agent_unavailable' },
    }
  }
  return response
}
