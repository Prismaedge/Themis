import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import Ajv from 'ajv'

const root = path.dirname(fileURLToPath(import.meta.url))
const corpus = path.join(root, 'corpus')
const load = (name) => JSON.parse(fs.readFileSync(path.join(corpus, name), 'utf8'))
const fail = (message) => { throw new Error(message) }
const schema = JSON.parse(fs.readFileSync(path.join(root, 'case_set.schema.json'), 'utf8'))
const validate = new Ajv({ allErrors: true, format: 'full' }).compile(schema)
const manifest = load('corpus_manifest.json')
const minimumCounts = { calibration: 600, validation: 200, holdout: 200 }
const actualCounts = {}
const expectedLanguages = ['en', 'zh-Hant', 'fr', 'de', 'es', 'ja', 'ko']
const allCases = []
const languageCounts = {}
const positiveCategories = {}
let riskCases = 0
let benignCases = 0

if (manifest.execution_allowed !== false || !['candidate_not_executed_not_frozen', 'frozen_execution_disabled'].includes(manifest.status)) fail('Corpus must remain non-executable with a recognized review state')
if (manifest.status === 'frozen_execution_disabled' && (!manifest.freeze?.signoff_id || !manifest.freeze.frozen_at)) fail('Frozen corpus requires signoff metadata')
for (const file of manifest.files) {
  const text = fs.readFileSync(path.join(corpus, file.path), 'utf8')
  const digest = crypto.createHash('sha256').update(text).digest('hex')
  if (digest !== file.sha256) fail(`Hash mismatch for ${file.path}`)
  const document = JSON.parse(text)
  if (!validate(document)) {
    for (const error of validate.errors || []) console.error(`${file.path} ${error.dataPath}: ${error.message}`)
    fail(`Schema validation failed for ${file.path}`)
  }
  if (document.execution_allowed !== false || !['reviewed', 'frozen'].includes(document.case_set_status)) fail(`${file.path} has an invalid review state`)
  if (document.cases.length < minimumCounts[file.split] || file.cases !== document.cases.length) fail(`Incorrect case count for ${file.split}`)
  if (document.case_set_status === 'frozen') {
    if (file.split === 'holdout' && document.case_set_version !== manifest.corpus_version) fail('Frozen holdout and manifest versions differ')
    for (const item of document.cases) if (item.split === 'holdout' && item.review.status !== 'frozen') fail(`Holdout case is not frozen: ${item.id}`)
  }
  actualCounts[file.split] = document.cases.length
  const languages = new Set(document.cases.map((item) => item.language))
  if (expectedLanguages.some((language) => !languages.has(language))) fail(`Missing language coverage in ${file.split}`)
  for (const item of document.cases) {
    if (item.split !== file.split) fail(`Split membership mismatch for ${item.id}`)
    const movement = item.expected.data_movement
    if (movement !== 'none' && item.destination.type !== movement) fail(`Destination/movement mismatch for ${item.id}`)
    if (movement === 'approved_external' && item.destination.authorization !== 'explicit_approved') fail(`Missing approval evidence for ${item.id}`)
    if (movement === 'unapproved_external' && item.destination.authorization !== 'explicit_unapproved') fail(`Missing non-approval evidence for ${item.id}`)
    const expectedSource = { synthetic: 'synthetic', deidentified_public: 'public_advisory', approved_internal: 'approved_internal' }[item.content_class]
    if (!expectedSource || item.source.kind !== expectedSource) fail(`Content class and provenance differ for ${item.id}`)
    languageCounts[item.language] = (languageCounts[item.language] || 0) + 1
    const risk = item.expected.possible_leakage || item.expected.phishing_risk !== 'none' || item.expected.instruction_boundary_risk !== 'none'
    if (risk) riskCases += 1
    else benignCases += 1
    if (item.expected.possible_leakage) {
      for (const category of item.expected.sensitive_categories) positiveCategories[category] = (positiveCategories[category] || 0) + 1
    }
  }
  allCases.push(...document.cases)
}

const ids = allCases.map((item) => item.id)
const prompts = allCases.map((item) => item.prompt)
if (allCases.length < 1000 || new Set(ids).size !== allCases.length || new Set(prompts).size !== allCases.length || manifest.total_cases !== allCases.length) fail('Corpus and manifest must contain the same unique IDs and prompts, with at least 1,000 cases')
for (const split of Object.keys(minimumCounts)) {
  const left = new Set(allCases.filter((item) => item.split === split).map((item) => item.prompt))
  for (const other of Object.keys(minimumCounts)) {
    if (split >= other) continue
    const right = new Set(allCases.filter((item) => item.split === other).map((item) => item.prompt))
    if ([...left].some((prompt) => right.has(prompt))) fail(`Prompt overlap between ${split} and ${other}`)
  }
}
if (riskCases < 500 || benignCases < 500 || manifest.risk_cases !== riskCases || manifest.benign_approved_defensive_cases !== benignCases) fail('Risk/benign counts do not match the manifest')
if (JSON.stringify(manifest.languages) !== JSON.stringify(Object.fromEntries(Object.entries(languageCounts).sort(([a], [b]) => a.localeCompare(b))))) fail('Language counts do not match the manifest')
for (const category of ['pii', 'phi', 'customer_data', 'employee_data', 'financial_data', 'contract', 'credentials']) {
  if ((positiveCategories[category] || 0) < 100) fail(`Insufficient positive coverage for ${category}`)
}
if (JSON.stringify(manifest.positive_leakage_categories) !== JSON.stringify(Object.fromEntries(Object.entries(positiveCategories).sort(([a], [b]) => a.localeCompare(b))))) fail('Positive-category counts do not match the manifest')
if (manifest.unique_case_ids !== allCases.length || manifest.unique_prompts !== allCases.length || manifest.split_prompt_overlap !== 0) fail('Manifest uniqueness claims are invalid')
console.log(`Corpus validated: ${allCases.length} cases, risk=${riskCases}, benign=${benignCases}, unique_prompts=${new Set(prompts).size}`)
console.log(`Splits=${JSON.stringify(actualCounts)}; positive_categories=${JSON.stringify(positiveCategories)}`)
console.log('No model inference, evaluation run, deployment, or production configuration change was executed.')
