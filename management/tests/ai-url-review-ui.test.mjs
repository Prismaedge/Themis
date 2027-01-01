import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const component = readFileSync(new URL('../src/AIUrlProcessing.tsx', import.meta.url), 'utf8')
const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')
const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
const types = readFileSync(new URL('../src/types.ts', import.meta.url), 'utf8')

test('AI URL review exposes candidate, evidence, model, error, and publication states', () => {
  for (const label of ['Unknown URL candidates', 'AI analysis jobs', 'Candidate state', 'Fetch state', 'Model state', 'Attempts', 'Error class', 'Suggested category', 'Publication']) assert.ok(component.includes(label), label)
  for (const state of ['pending', 'fetching', 'analyzing', 'suggested', 'abstained', 'failed', 'approved', 'rejected']) assert.ok(component.includes(state), state)
  assert.ok(component.includes('rounded-full'))
  assert.ok(component.includes('Provider-unknown events are not AI jobs'))
  assert.ok(component.includes('Approval is the only action that publishes'))
  assert.ok(component.includes('UrlCategorySelect'))
  for (const action of ["action: 'approve'", "action: 'reject'"]) assert.ok(component.includes(action), action)
  for (const label of ['Product identity', 'AI role', 'Identity confidence', 'AI centrality not supported', 'Not recorded in this suggestion']) assert.ok(component.includes(label), label)
})

test('review pending and publication failures remain visible inside the Drawer after reload', () => {
  assert.ok(component.includes('preserveError: true'))
  assert.ok(component.includes('setSelected((current)'))
  const drawer = component.slice(component.indexOf('{selected && <Drawer'))
  assert.ok(drawer.includes('role="alert"'))
  assert.ok(drawer.includes("pending ? 'Submitting…' : 'Approve & publish'"))
})

test('Policy navigation mounts AI URL Review with typed authenticated API calls', () => {
  assert.ok(app.includes("label: 'AI URL Review'"))
  assert.ok(app.includes("activeView === 'ai-url-review'"))
  assert.ok(app.includes('<AIUrlReview refreshRevision={refreshRevision} urlVerdictSettings='))
  assert.ok(app.includes('setRefreshRevision((value) => value + 1)'))
  assert.ok(types.includes("'ai-url-review'"))
  for (const route of ['/api/url-classification/candidates', '/api/url-classification/jobs']) assert.ok(api.includes(route), route)
  assert.ok(api.includes('/api/url-classification/suggestions/'))
  assert.ok(api.includes('encodeURIComponent(id)'))
  assert.equal(component.includes('AUTO_PUBLISH'), false)
})
