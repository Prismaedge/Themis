import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')
const workspace = readFileSync(new URL('../src/AIUrlReview.tsx', import.meta.url), 'utf8')
const processing = readFileSync(new URL('../src/AIUrlProcessing.tsx', import.meta.url), 'utf8')
const settings = readFileSync(new URL('../src/Settings.tsx', import.meta.url), 'utf8')

test('standalone workspace owns four accessible panels exactly once', () => {
  const policy = app.slice(app.indexOf('const policyNavigation'), app.indexOf('const objectNavigation'))
  assert.ok(!policy.includes('ai-url-review'))
  assert.ok(app.indexOf('renderNavItem(extensionNavigation)') < app.indexOf('renderNavItem(aiUrlReviewNavigation)'))
  assert.ok(app.indexOf('renderNavItem(aiUrlReviewNavigation)') < app.indexOf("renderNavGroup('Settings'"))
  for (const label of ['Processing', 'Reviewed labels', 'Provider & feeds', 'AI feedback']) assert.ok(workspace.includes(label), label)
  for (const component of ['AIUrlProcessing', 'ReviewedUrlClassifications', 'UrlVerdictSettings', 'AiTrainingFeedback']) assert.ok(workspace.includes(`<${component}`), component)
  assert.ok(workspace.includes('role="tablist"'))
  assert.ok(workspace.includes('role="tabpanel"'))
  assert.ok(workspace.includes('hidden={active !=='))
  assert.ok(workspace.includes('AI URL runtime status'))
  assert.ok(workspace.includes('urlClassificationStatus'))
  assert.ok(!workspace.includes('THEMIS_URL_CLASSIFICATION_MODEL_TOKEN'))
  assert.ok(processing.includes('export function AIUrlProcessing({ refreshRevision }: { refreshRevision: number })'))
  assert.ok(workspace.includes('[loadStatus, refreshRevision]'))
  assert.ok(processing.includes('[load, refreshRevision]'))
})

test('General no longer mounts URL-specific components', () => {
  for (const component of ['UrlVerdictSettings', 'ReviewedUrlClassifications', 'AiTrainingFeedback']) assert.ok(!settings.includes(`<${component}`))
})
