import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import Ajv from 'ajv'

const root = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const getArg = (name, fallback) => {
  const index = args.indexOf(name)
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback
}
const signoffIndex = args.indexOf('--signoff')
if (signoffIndex < 0 || !args[signoffIndex + 1]) throw new Error('Usage: node validate_review_signoff.mjs --signoff <relative-path> [--corpus-file <path>] [--manifest <path>] [--allow-pending]')
const allowPending = args.includes('--allow-pending')
const signoffPath = path.resolve(root, args[signoffIndex + 1])
if (!signoffPath.startsWith(root + path.sep)) throw new Error('Signoff must be inside the enforcement/v1 directory')
const load = (name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'))
const signoff = JSON.parse(fs.readFileSync(signoffPath, 'utf8'))
const schema = load('review_signoff.schema.json')
const validate = new Ajv({ allErrors: true, format: 'full' }).compile(schema)
if (!validate(signoff)) {
  for (const error of validate.errors || []) console.error(`${error.dataPath || '<root>'}: ${error.message}`)
  throw new Error('Signoff schema validation failed')
}

const holdoutPath = path.resolve(root, getArg('--corpus-file', 'corpus/holdout.json'))
const manifestPath = path.resolve(root, getArg('--manifest', 'corpus/corpus_manifest.json'))
for (const target of [holdoutPath, manifestPath]) if (!target.startsWith(root + path.sep)) throw new Error('Corpus and manifest must be inside the enforcement/v1 directory')
const holdout = JSON.parse(fs.readFileSync(holdoutPath, 'utf8'))
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
const digest = crypto.createHash('sha256').update(fs.readFileSync(holdoutPath)).digest('hex')
const casesById = new Map(holdout.cases.map((item) => [item.id, item]))
const minimumReviewedCases = Math.max(70, Math.ceil(holdout.cases.length / 2))
const minimumIndependentCases = Math.max(35, Math.ceil(holdout.cases.length / 4))
const reasons = []
if (signoff.decision !== 'approved') reasons.push('decision is not approved')
if (signoff.execution_authorized !== false) reasons.push('execution must remain unauthorized')
if (signoff.reviewed_holdout_sha256 !== digest) reasons.push('reviewed holdout SHA-256 does not match the current file')
if (signoff.corpus_version !== manifest.corpus_version || signoff.plan_version !== manifest.plan_version) reasons.push('plan or corpus version mismatch')
if (signoff.target_case_set_version === holdout.case_set_version) reasons.push('target case-set version must be a new version')

const reviewers = new Map(signoff.reviewers.map((item) => [item.role, item]))
for (const role of ['data_owner', 'security_owner', 'privacy_owner']) {
  if (!reviewers.has(role) || reviewers.get(role).decision !== 'approved') reasons.push(`${role} approval is missing`)
}
if (new Set(signoff.reviewers.map((item) => item.name)).size !== signoff.reviewers.length) reasons.push('reviewer names must be distinct')
if (signoff.reviewers.some((item) => item.decision !== 'approved')) reasons.push('not all reviewers approved')

const reviewedLanguages = new Set(signoff.language_reviews.map((item) => item.language))
for (const language of ['en', 'zh-Hant', 'fr', 'de', 'es', 'ja', 'ko']) {
  const review = signoff.language_reviews.find((item) => item.language === language)
  if (!review || review.decision !== 'approved') reasons.push(`language approval missing: ${language}`)
}
if (reviewedLanguages.size !== 7) reasons.push('language reviews must cover exactly seven languages')
if (new Set(signoff.reviewed_case_ids).size !== signoff.reviewed_case_ids.length) reasons.push('reviewed_case_ids must be unique')
if (signoff.reviewed_case_ids.length < minimumReviewedCases) reasons.push(`at least ${minimumReviewedCases} reviewed holdout cases are required`)
for (const id of signoff.reviewed_case_ids) if (!casesById.has(id)) reasons.push(`reviewed case is not in the holdout: ${id}`)
if (new Set(signoff.independent_case_ids).size !== signoff.independent_case_ids.length) reasons.push('independent_case_ids must be unique')
if (signoff.independent_case_ids.length < minimumIndependentCases) reasons.push(`at least ${minimumIndependentCases} independently authored holdout cases are required`)
for (const id of signoff.independent_case_ids) {
  const item = casesById.get(id)
  if (!item) reasons.push(`independent case is not in the holdout: ${id}`)
  else if (item.source.authorship !== 'independent_human') reasons.push(`independent case lacks independent_human authorship: ${id}`)
}

const report = {
  signoff_id: signoff.signoff_id,
  eligible_to_freeze: reasons.length === 0,
  execution_authorized: false,
  holdout_sha256: digest,
  corpus_file: path.relative(root, holdoutPath),
  manifest: path.relative(root, manifestPath),
  minimum_reviewed_cases: minimumReviewedCases,
  minimum_independent_cases: minimumIndependentCases,
  reviewed_case_count: signoff.reviewed_case_ids.length,
  independent_case_count: signoff.independent_case_ids.length,
  reasons,
  file_changes: 'none; this checker does not freeze the holdout or execute evaluation',
}
console.log(JSON.stringify(report, null, 2))
if (reasons.length && !allowPending) process.exitCode = 2
