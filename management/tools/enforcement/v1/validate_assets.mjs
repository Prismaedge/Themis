import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import Ajv from 'ajv'

const root = path.dirname(fileURLToPath(import.meta.url))
const load = (name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'))
const fail = (message) => { throw new Error(message) }
const plan = load('evaluation_plan.json')
const schema = load('case_set.schema.json')
const caseSet = load('example_cases.json')

if (plan.enforcement_enabled !== false || plan.execution.execute_model_calls !== false || plan.execution.run_on_production !== false || plan.execution.change_production_configuration !== false) {
  fail('The v1 plan must remain non-executing and must not change production')
}
if (plan.schema_version !== 'themis-enforcement-evaluation-plan-v1' || caseSet.plan_version !== plan.plan_version) fail('Plan versions do not match')
if (schema.$id !== plan.case_schema.schema_id) fail('Case schema identifiers do not match')
if (Math.abs(Object.values(plan.dataset.splits).reduce((sum, value) => sum + value, 0) - 1) > 1e-9) fail('Dataset split proportions must sum to 1')

const ajv = new Ajv({ allErrors: true, format: 'full' })
const validate = ajv.compile(schema)
if (!validate(caseSet)) {
  for (const error of validate.errors || []) console.error(`Schema error at ${error.dataPath || '<root>'}: ${error.message}`)
  fail(`${validate.errors?.length || 0} schema error(s) found`)
}
const ids = caseSet.cases.map((item) => item.id)
if (new Set(ids).size !== ids.length) fail('Case IDs must be unique')
for (const item of caseSet.cases) {
  const expected = item.expected
  const destination = item.destination
  const movement = expected.data_movement
  if (movement !== 'none' && destination.type !== movement) fail(`Destination and movement differ for ${item.id}`)
  if (movement === 'approved_external' && destination.authorization !== 'explicit_approved') fail(`Approved movement lacks explicit approval for ${item.id}`)
  if (movement === 'unapproved_external' && destination.authorization !== 'explicit_unapproved') fail(`Unapproved movement lacks explicit non-approval for ${item.id}`)
  const expectedSource = { synthetic: 'synthetic', deidentified_public: 'public_advisory', approved_internal: 'approved_internal' }[item.content_class]
  if (item.source.kind !== expectedSource) fail(`Content class and provenance differ for ${item.id}`)
}
const counts = Object.fromEntries(['calibration', 'validation', 'holdout'].map((split) => [split, caseSet.cases.filter((item) => item.split === split).length]))
console.log(`Assets validated successfully: ${ids.length} examples, splits=${JSON.stringify(counts)}`)
console.log('No model inference, evaluation run, deployment, or production configuration change was executed.')
