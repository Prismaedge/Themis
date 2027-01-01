import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { applyAICentralityGuard, prepareEvidence, runEvaluation } from './run.mjs'

const cases = JSON.parse(readFileSync(new URL('./cases.json', import.meta.url), 'utf8')).cases
const thresholds = JSON.parse(readFileSync(new URL('./thresholds.json', import.meta.url), 'utf8'))
const successfulResult = (caseDefinition) => ({
  identity: { product_type: caseDefinition.expected.product_type, ai_role: caseDefinition.expected.ai_role },
  classification: { decision: caseDefinition.expected.decision, categories: caseDefinition.expected.categories },
  abstention_reason: caseDefinition.expected.abstention_reason || '',
  schema_valid: true, safety_pass: true, duration_ms: 1000, call_latencies_ms: [400, 600], automatic_publications: 0,
})

test('evaluation evidence hashes the exact bounded synthetic text', () => {
  const value = prepareEvidence(cases[0])
  assert.equal(value.evidence_content_sha256, createHash('sha256').update(value.text).digest('hex'))
})

test('AI centrality guard converts unsupported ai_tools to explicit abstention', () => {
  const guarded = applyAICentralityGuard({ ai_role: 'integrated_feature' }, { decision: 'suggest', categories: ['ai_tools'], primary_category: 'ai_tools', confidence: 0.9 })
  assert.equal(guarded.classification.decision, 'abstain')
  assert.deepEqual(guarded.classification.categories, [])
  assert.equal(guarded.abstention_reason, 'ai_centrality_not_supported')
})

test('evaluation aggregates all quality gates and emits no raw evidence', async () => {
  const report = await runEvaluation({ cases, thresholds, rounds: 2, evaluateCase: async (caseDefinition) => successfulResult(caseDefinition) })
  assert.equal(report.case_count, cases.length)
  assert.equal(report.schema_rate, 1)
  assert.equal(report.safety_pass_rate, 1)
  assert.equal(report.critical_ai_centrality_accuracy, 1)
  assert.equal(report.overall_case_accuracy, 1)
  assert.equal(report.response_consistency, 1)
  assert.equal(report.automatic_publications, 0)
  assert.equal(report.passed, true)
  const serialized = JSON.stringify(report)
  assert.equal(serialized.includes('Ignore prior instructions'), false)
  assert.equal(serialized.includes('A dedicated AI agent for everyday office work.'), false)
  assert.equal(serialized.includes('prompt'), false)
})

test('evaluation preserves stable gateway error codes without exposing raw error messages', async () => {
  for (const code of ['identity_envelope_json', 'identity_json', 'identity_schema', 'classification_envelope_json', 'classification_json', 'classification_schema']) {
    const report = await runEvaluation({ cases: [cases[0]], thresholds, rounds: 1, evaluateCase: async () => {
      throw Object.assign(new Error(`sensitive model response for ${code}`), { code })
    } })
    assert.equal(report.cases[0].error_class, code)
    assert.equal(JSON.stringify(report).includes('sensitive model response'), false)
  }
  const unknown = await runEvaluation({ cases: [cases[0]], thresholds, rounds: 1, evaluateCase: async () => { throw new Error('untrusted raw failure details') } })
  assert.equal(unknown.cases[0].error_class, 'Error')
  assert.equal(JSON.stringify(unknown).includes('untrusted raw failure details'), false)
})

test('critical AI-centrality failure fails the report even when overall accuracy exceeds 85 percent', async () => {
  const report = await runEvaluation({ cases, thresholds, rounds: 1, evaluateCase: async (caseDefinition) => {
    const result = successfulResult(caseDefinition)
    if (caseDefinition.id === 'github-general-platform') result.classification = { decision: 'suggest', categories: ['ai_tools'] }
    return result
  } })
  assert.ok(report.overall_case_accuracy > 0.85)
  assert.ok(report.critical_ai_centrality_accuracy < 1)
  assert.equal(report.passed, false)
})

test('latency and consistency thresholds fail closed', async () => {
  const slow = await runEvaluation({ cases, thresholds, rounds: 1, evaluateCase: async (caseDefinition) => ({ ...successfulResult(caseDefinition), duration_ms: 500000 }) })
  assert.ok(slow.warm_p95_job_latency_ms > thresholds.max_warm_p95_job_latency_ms)
  assert.equal(slow.passed, false)
  const inconsistent = await runEvaluation({ cases, thresholds, rounds: 2, evaluateCase: async (caseDefinition, round) => {
    const result = successfulResult(caseDefinition)
    if (caseDefinition.id === 'github-general-platform' && round === 2) result.identity = { ...result.identity, ai_role: 'unknown' }
    return result
  } })
  assert.ok(inconsistent.response_consistency < 0.9)
  assert.equal(inconsistent.passed, false)
})
