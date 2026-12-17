import assert from 'node:assert/strict'
import test from 'node:test'
import { browserEvidencePresentation } from './findingPresentation.ts'

test('browser evidence explains why it is supporting evidence', () => {
  const result = browserEvidencePresentation({ provider: 'Gemini', artifact_kind: 'attachment', coverage: 'full', correlation_state: 'matched', reason_code: 'ok' })
  assert.equal(result.title, 'Browser sensor observation')
  assert.match(result.explanation, /original file observed before provider encoding/i)
  assert.match(result.explanation, /supporting evidence/i)
})

test('superseded browser evidence remains audit-only and does not claim delivery', () => {
  const result = browserEvidencePresentation({ provider: 'Gemini', artifact_kind: 'prompt', coverage: 'full', correlation_state: 'superseded', reason_code: 'ok' })
  assert.equal(result.title, 'Superseded browser observation')
  assert.match(result.explanation, /later attempt/i)
  assert.match(result.explanation, /does not create another session or prove delivery/i)
})
