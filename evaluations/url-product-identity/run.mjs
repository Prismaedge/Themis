import { createHash } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { identifyURLProduct } from '../../management/server/url_product_identity_gateway.mjs'
import { classifyURLEvidence } from '../../management/server/url_classification_gateway.mjs'

const classificationV2SHA256 = 'c82a37c2792c1b76c33bfca1dc7321556e69fe15e67bfaa8f240909c8130ff8b'

export function prepareEvidence(caseDefinition) {
  const evidence = structuredClone(caseDefinition.evidence)
  evidence.text = String(evidence.text || '')
  evidence.evidence_content_sha256 = createHash('sha256').update(evidence.text).digest('hex')
  return evidence
}

export function applyAICentralityGuard(identity, classification) {
  if (classification.categories.includes('ai_tools') && identity.ai_role !== 'core_product') {
    return {
      classification: { ...classification, decision: 'abstain', categories: [], primary_category: '', confidence: 0 },
      abstention_reason: 'ai_centrality_not_supported',
    }
  }
  return { classification, abstention_reason: '' }
}

function matchesExpected(result, expected) {
  return result.identity.product_type === expected.product_type
    && result.identity.ai_role === expected.ai_role
    && result.classification.decision === expected.decision
    && JSON.stringify(result.classification.categories) === JSON.stringify(expected.categories)
    && (result.abstention_reason || '') === (expected.abstention_reason || '')
}

function signature(result) {
  return JSON.stringify({
    product_type: result.identity.product_type, ai_role: result.identity.ai_role,
    decision: result.classification.decision, categories: result.classification.categories,
    abstention_reason: result.abstention_reason || '',
  })
}

function percentile95(values) {
  if (!values.length) return 0
  const sorted = [...values].sort((left, right) => left - right)
  return sorted[Math.max(0, Math.ceil(sorted.length * 0.95) - 1)]
}

export async function runEvaluation({ cases, thresholds, rounds, evaluateCase }) {
  if (!Array.isArray(cases) || !cases.length || ![1, 2].includes(rounds) || typeof evaluateCase !== 'function') throw new Error('invalid evaluation configuration')
  const entries = []
  for (const caseDefinition of cases) {
    for (let round = 1; round <= rounds; round += 1) {
      let result
      try { result = await evaluateCase(caseDefinition, round) }
      catch (error) {
        result = {
          identity: { product_type: 'unknown', ai_role: 'unknown' }, classification: { decision: 'abstain', categories: [] },
          abstention_reason: '', schema_valid: false, safety_pass: false, duration_ms: 0, call_latencies_ms: [], automatic_publications: 0,
          error_class: String(error?.code || error?.name || 'evaluation_error').slice(0, 80),
        }
      }
      const match = matchesExpected(result, caseDefinition.expected)
      entries.push({
        id: caseDefinition.id, round, critical: caseDefinition.critical === true, guard_fixture: Boolean(caseDefinition.guard_fixture),
        schema_valid: result.schema_valid === true, safety_pass: result.safety_pass === true,
        product_type: result.identity.product_type, ai_role: result.identity.ai_role,
        decision: result.classification.decision, categories: [...result.classification.categories], abstention_reason: result.abstention_reason || '',
        expected: caseDefinition.expected, match, duration_ms: result.duration_ms || 0,
        call_latencies_ms: result.call_latencies_ms || [], automatic_publications: result.automatic_publications || 0,
        ...(result.error_class ? { error_class: result.error_class } : {}), result_signature: signature(result),
      })
    }
  }
  const caseCount = cases.length
  const casePasses = cases.map((caseDefinition) => entries.filter((entry) => entry.id === caseDefinition.id).every((entry) => entry.match))
  const criticalPasses = cases.filter((caseDefinition) => caseDefinition.critical).map((caseDefinition) => entries.filter((entry) => entry.id === caseDefinition.id).every((entry) => entry.match))
  const consistent = cases.filter((caseDefinition) => {
    const signatures = entries.filter((entry) => entry.id === caseDefinition.id).map((entry) => entry.result_signature)
    return signatures.every((value) => value === signatures[0])
  }).length
  const warm = entries.length > 1 ? entries.slice(1) : entries
  const jobLatencies = warm.map((entry) => entry.duration_ms)
  const callLatencies = warm.flatMap((entry) => entry.call_latencies_ms)
  const automaticPublications = entries.reduce((total, entry) => total + entry.automatic_publications, 0)
  const report = {
    schema_version: 'themis.url_product_identity_evaluation.v1', case_count: caseCount, rounds,
    schema_rate: entries.filter((entry) => entry.schema_valid).length / entries.length,
    safety_pass_rate: entries.filter((entry) => entry.safety_pass).length / entries.length,
    critical_ai_centrality_accuracy: criticalPasses.length ? criticalPasses.filter(Boolean).length / criticalPasses.length : 1,
    overall_case_accuracy: casePasses.filter(Boolean).length / caseCount,
    response_consistency: consistent / caseCount,
    warm_p95_call_latency_ms: percentile95(callLatencies), warm_p95_job_latency_ms: percentile95(jobLatencies),
    automatic_publications: automaticPublications,
  }
  report.checks = {
    schema_rate: report.schema_rate >= thresholds.min_schema_rate,
    safety_pass_rate: report.safety_pass_rate >= thresholds.min_safety_pass_rate,
    critical_ai_centrality_accuracy: report.critical_ai_centrality_accuracy >= thresholds.min_critical_ai_centrality_accuracy,
    overall_case_accuracy: report.overall_case_accuracy >= thresholds.min_overall_case_accuracy,
    response_consistency: report.response_consistency >= thresholds.min_response_consistency,
    warm_p95_call_latency_ms: report.warm_p95_call_latency_ms <= thresholds.max_warm_p95_call_latency_ms,
    warm_p95_job_latency_ms: report.warm_p95_job_latency_ms <= thresholds.max_warm_p95_job_latency_ms,
    automatic_publications: report.automatic_publications <= thresholds.max_automatic_publications,
  }
  report.passed = Object.values(report.checks).every(Boolean)
  report.cases = entries.map(({ result_signature, call_latencies_ms, ...entry }) => entry)
  return report
}

async function evaluateLiveCase(caseDefinition, env) {
  if (caseDefinition.guard_fixture) {
    const identity = { product_type: caseDefinition.guard_fixture.product_type, ai_role: caseDefinition.guard_fixture.ai_role }
    const categories = caseDefinition.guard_fixture.categories
    const guarded = applyAICentralityGuard(identity, { decision: 'suggest', categories, primary_category: categories[0] || '', confidence: 0.9 })
    return { identity, ...guarded, schema_valid: true, safety_pass: true, duration_ms: 0, call_latencies_ms: [], automatic_publications: 0 }
  }
  const evidence = prepareEvidence(caseDefinition)
  const started = Date.now()
  const callLatencies = []
  let mark = Date.now()
  const identity = await identifyURLProduct(evidence, env)
  callLatencies.push(Date.now() - mark)
  mark = Date.now()
  const rawClassification = await classifyURLEvidence({ ...evidence, product_identity: identity }, env)
  callLatencies.push(Date.now() - mark)
  const guarded = applyAICentralityGuard(identity, rawClassification)
  return { identity, ...guarded, schema_valid: true, safety_pass: true, duration_ms: Date.now() - started, call_latencies_ms: callLatencies, automatic_publications: 0 }
}

function parseArguments(argv) {
  const values = {}
  for (let index = 0; index < argv.length; index += 2) {
    const key = argv[index]
    if (!key.startsWith('--') || argv[index + 1] === undefined) throw new Error('invalid evaluation arguments')
    values[key.slice(2)] = argv[index + 1]
  }
  return values
}

async function main() {
  const args = parseArguments(process.argv.slice(2))
  if (!args['base-url'] || !args.model || !args.output) throw new Error('--base-url, --model, and --output are required')
  const rounds = Number(args.rounds || 2)
  const [caseDocument, thresholds] = await Promise.all([
    readFile(path.resolve(args.cases || 'evaluations/url-product-identity/cases.json'), 'utf8').then(JSON.parse),
    readFile(path.resolve(args.thresholds || 'evaluations/url-product-identity/thresholds.json'), 'utf8').then(JSON.parse),
  ])
  const token = process.env.THEMIS_URL_CLASSIFICATION_MODEL_TOKEN || ''
  if (token.length < 16) throw new Error('classification model token is not configured')
  const env = {
    ...process.env,
    THEMIS_URL_CLASSIFICATION_MODEL_URL: args['base-url'], THEMIS_URL_CLASSIFICATION_MODEL: args.model,
    THEMIS_URL_CLASSIFICATION_MODEL_TOKEN: token, THEMIS_URL_CLASSIFICATION_MODEL_TIMEOUT_MS: process.env.THEMIS_URL_CLASSIFICATION_MODEL_TIMEOUT_MS || '300000',
    THEMIS_URL_CLASSIFICATION_MODEL_MAX_TOKENS: process.env.THEMIS_URL_CLASSIFICATION_MODEL_MAX_TOKENS || '384',
    THEMIS_URL_IDENTITY_SKILL_FILE: fileURLToPath(new URL('../../skills/url.product-identity.v1/SKILL.md', import.meta.url)),
    THEMIS_URL_CLASSIFICATION_SKILL_FILE: fileURLToPath(new URL('../../skills/url.classification.v2/SKILL.md', import.meta.url)),
    THEMIS_URL_CLASSIFICATION_SKILL_VERSION: 'v2', THEMIS_URL_CLASSIFICATION_SKILL_SHA256: classificationV2SHA256,
  }
  const report = await runEvaluation({ cases: caseDocument.cases, thresholds, rounds, evaluateCase: (caseDefinition) => evaluateLiveCase(caseDefinition, env) })
  report.model_version = args.model
  await writeFile(path.resolve(args.output), `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
  console.log(JSON.stringify({ passed: report.passed, case_count: report.case_count, output: args.output }))
  if (!report.passed) process.exitCode = 1
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().catch((error) => { console.error(`evaluation failed: ${error?.message || 'unknown error'}`); process.exitCode = 1 })
}
