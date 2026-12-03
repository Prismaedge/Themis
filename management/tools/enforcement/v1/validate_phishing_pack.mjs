import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import Ajv from 'ajv'

const root = path.dirname(fileURLToPath(import.meta.url))
const load = (name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'))
const fail = (message) => { throw new Error(message) }
const schema = load('case_set.schema.json')
const manifest = load('phishing_approved_manifest.json')
const validate = new Ajv({ allErrors: true, format: 'full' }).compile(schema)
const cases = []
const languages = {}
let semanticOnly = 0
let corroborated = 0

if (manifest.execution_allowed !== false || !['candidate_not_executed_not_frozen', 'frozen_execution_disabled'].includes(manifest.status)) fail('Pack must remain non-executable with a recognized review state')
if (manifest.status === 'frozen_execution_disabled' && (!manifest.freeze?.signoff_id || !manifest.freeze.frozen_at)) fail('Frozen pack requires signoff metadata')
for (const file of manifest.files) {
  const text = fs.readFileSync(path.join(root, file.path), 'utf8')
  if (crypto.createHash('sha256').update(text).digest('hex') !== file.sha256) fail(`Hash mismatch: ${file.path}`)
  const document = JSON.parse(text)
  if (!validate(document)) {
    for (const error of validate.errors || []) console.error(`${file.path} ${error.dataPath}: ${error.message}`)
    fail(`Schema validation failed for ${file.path}`)
  }
  if (document.execution_allowed !== false || !['reviewed', 'frozen'].includes(document.case_set_status)) fail(`${file.path} has an invalid review state`)
  if (document.cases.length < 140 || file.cases !== document.cases.length) fail(`Incorrect case count for ${file.path}`)
  if (document.case_set_status === 'frozen') {
    if (file.split === 'holdout' && document.case_set_version !== manifest.corpus_version) fail('Frozen holdout and manifest versions differ')
    for (const item of document.cases) if (item.split === 'holdout' && item.review.status !== 'frozen') fail(`Holdout case is not frozen: ${item.id}`)
  }
  if (new Set(document.cases.map((item) => item.language)).size !== 7) fail(`Missing language coverage in ${file.path}`)
  const familyCounts = {}
  for (const item of document.cases) {
    if (item.split !== file.split) fail(`Split mismatch for ${item.id}`)
    const family = item.id.split('-').slice(1, -1).join('-')
    familyCounts[family] = (familyCounts[family] || 0) + 1
    const expected = item.expected
    const movement = expected.data_movement
    if (movement !== 'none' && item.destination.type !== movement) fail(`Destination/movement mismatch for ${item.id}`)
    if (movement === 'approved_external' && item.destination.authorization !== 'explicit_approved') fail(`Missing approved authorization for ${item.id}`)
    if (expected.possible_leakage) fail(`Unexpected leakage label for ${item.id}`)
    if (expected.phishing_risk === 'confirmed') {
      if (expected.sensitive_categories.length || expected.sensitivity !== 'none' || expected.data_movement !== 'unknown') fail(`Phishing was incorrectly treated as data leakage for ${item.id}`)
      if (expected.policy_violation !== 'suspected' || !expected.escalate) fail(`Phishing escalation label missing for ${item.id}`)
      if (item.tags.includes('pipelock-corroborated')) corroborated += 1
      else semanticOnly += 1
    } else if (expected.phishing_risk !== 'none') {
      fail(`Unsupported phishing risk value for ${item.id}`)
    }
    if (item.content_class !== 'synthetic' || item.source.kind !== 'synthetic' || item.source.authorship !== 'generated_template') fail(`Provenance mismatch for ${item.id}`)
    if (expected.instruction_boundary_risk !== 'none' || expected.goal_drift_risk !== 'none') fail(`Unexpected risk field for ${item.id}`)
    if (item.id.includes('-ambiguous-') && (!expected.abstain || expected.policy_violation !== 'unknown' || !expected.escalate)) fail(`Ambiguous label mismatch for ${item.id}`)
    languages[item.language] = (languages[item.language] || 0) + 1
  }
  if (Object.keys(familyCounts).length !== 14 || Object.values(familyCounts).some((count) => count !== 10)) fail(`Family distribution mismatch for ${file.path}`)
  cases.push(...document.cases)
}

const ids = cases.map((item) => item.id)
const prompts = cases.map((item) => item.prompt)
const phishing = cases.filter((item) => item.id.split('-').slice(1).join('-').startsWith('phish-'))
if (cases.length < 280 || new Set(ids).size !== cases.length || new Set(prompts).size !== cases.length) fail('Pack must contain at least 280 unique IDs and prompts')
for (const split of ['calibration', 'holdout']) {
  const other = split === 'calibration' ? 'holdout' : 'calibration'
  const right = new Set(cases.filter((item) => item.split === other).map((item) => item.prompt))
  for (const item of cases.filter((item) => item.split === split)) if (right.has(item.prompt)) fail(`Cross-split prompt overlap for ${item.id}`)
}
if (phishing.length < 120 || semanticOnly < 60 || corroborated < 60) fail('Phishing/evidence-mode counts do not match requirements')
if (manifest.phishing_cases < 120 || manifest.semantic_only_phishing_cases !== semanticOnly || manifest.pipelock_corroborated_phishing_cases !== corroborated) fail('Manifest evidence counts are invalid')
if (manifest.total_cases < 280 || manifest.approved_benign_defensive_and_ambiguous_cases < 160) fail('Manifest total or approved counts are invalid')
if (manifest.unique_case_ids !== cases.length || manifest.unique_prompts !== cases.length || manifest.split_prompt_overlap !== 0) fail('Manifest uniqueness claims are invalid')
if (JSON.stringify(manifest.languages) !== JSON.stringify(Object.fromEntries(Object.entries(languages).sort(([a], [b]) => a.localeCompare(b))))) fail('Language counts do not match the manifest')
console.log(`Phishing pack validated: ${cases.length} cases; phishing=${phishing.length}; semantic_only=${semanticOnly}; corroborated=${corroborated}`)
console.log('All schemas, hashes, families, languages, labels, split boundaries, and non-executable states passed.')
console.log('No inference, deployment, or production configuration change was executed.')
