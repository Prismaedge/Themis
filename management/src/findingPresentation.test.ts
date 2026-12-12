import test from 'node:test'
import assert from 'node:assert/strict'
import type { Finding } from './types.ts'
import { presentSessionFindings, supportingEvidenceReason } from './findingPresentation.ts'

type SessionFinding = Finding & { id: string }

function finding(id: string, ruleID: string, attachment = false): SessionFinding {
  return {
    id, source: 'pipelock', kind: 'secret_or_dlp', rule_id: ruleID, severity: attachment ? 'critical' : 'medium',
    action: 'observe', description: 'Matched content withheld',
    attachment: attachment ? { format: 'csv', complete: true, coverage: 'full', size_bytes: 19933635, sha256: 'synthetic', rows: 100000, restricted: true } : undefined,
  }
}

test('sessions without structured attachments retain the flat finding layout', () => {
  const findings = [finding('one', 'Credit Card Number'), finding('two', 'JWT Token')]
  const result = presentSessionFindings(findings)
  assert.equal(result.grouped, false)
  assert.deepEqual(result.primary, findings)
  assert.deepEqual(result.supporting, [])
})

test('structured attachment becomes primary and related rules remain supporting evidence', () => {
  const findings = [finding('primary', 'attachment_bulk_sensitive_data', true), finding('phone', 'healthcare-phi-pii:dlp-phi-phone-us'), finding('card', 'Credit Card Number')]
  const result = presentSessionFindings(findings)
  assert.equal(result.grouped, true)
  assert.deepEqual(result.primary.map((item) => item.id), ['primary'])
  assert.deepEqual(result.supporting.map((item) => item.finding.id), ['phone', 'card'])
  assert.match(result.supporting[0].reason, /same inspected attachment/i)
  assert.match(result.supporting[0].reason, /not a separate/i)
  assert.match(result.supporting[1].reason, /financial/i)
})

test('supporting evidence explanation names the matching rule without exposing matched values', () => {
  const generic = finding('generic', 'Hostname Exfiltration')
  const reason = supportingEvidenceReason(generic)
  assert.match(reason, /Hostname Exfiltration/)
  assert.match(reason, /same session/i)
  assert.doesNotMatch(reason, /Matched Secret Value/)
})
