import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const component = readFileSync(new URL('../src/AiTrainingFeedback.tsx', import.meta.url), 'utf8')
const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
const settings = readFileSync(new URL('../src/AIUrlReview.tsx', import.meta.url), 'utf8')

test('console exposes governed feedback without enforcement or automatic training', () => {
  for (const label of ['Submit AI feedback', 'Approve for dataset', 'Revoke from dataset', 'Export approved dataset']) assert.ok(component.includes(label))
  assert.match(component, /does not change enforcement/)
  assert.match(component, /does not start training/)
  for (const route of ['/api/ai-training-feedback', '/api/ai-training-feedback/audit', '/api/ai-training-feedback/export']) assert.ok(api.includes(route))
  assert.ok(settings.includes('<AiTrainingFeedback/>'))
  assert.ok(component.includes('UrlCategorySelect'))
})
