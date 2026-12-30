import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const component = readFileSync(new URL('../src/ReviewedUrlClassifications.tsx', import.meta.url), 'utf8')
const settings = readFileSync(new URL('../src/AIUrlReview.tsx', import.meta.url), 'utf8')
const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')

test('reviewed URL console exposes every required review and recovery workflow', () => {
  for (const label of ['Reviewed URL classifications', 'Submit for review', 'Atomic CSV import', 'Filter reviewed URL status', 'Reconcile provider', 'Audit history']) assert.ok(component.includes(label), label)
  for (const action of ['edit', 'approve', 'reject', 'revoke']) assert.ok(component.includes(`action: '${action}'`), action)
  assert.ok(component.includes('Host-only custom labels require approval'))
  assert.ok(component.includes('never suppress UT1 or phishing verdicts'))
  assert.ok(component.includes('row_errors'))
  assert.equal(component.includes('{csv}'), false, 'raw CSV must not be rendered')
})

test('Settings mounts the reviewed console and API routes encode entry identity', () => {
  const verdict = settings.indexOf('<UrlVerdictSettings')
  const reviewed = settings.indexOf('<ReviewedUrlClassifications/>')
  assert.ok(verdict >= 0 && reviewed > verdict)
  assert.ok(api.includes("'/api/reviewed-url-classifications/import'"))
  assert.ok(api.includes('encodeURIComponent(id)'))
  assert.ok(api.includes("'/api/reviewed-url-classifications/audit'"))
  assert.ok(api.includes('failure.details = body'))
})
