import assert from 'node:assert/strict'
import fs from 'node:fs'
import Ajv2020 from '../management/node_modules/ajv/dist/2020.js'

const ajv = new Ajv2020({ allErrors: true, strict: true })
for (const [schemaPath, dataPath] of [
  ['verification/bug-ledger.schema.json', 'verification/bug-ledger.json'],
  ['verification/invariant-registry.schema.json', 'verification/invariant-registry.json'],
  ['verification/reference-inventory.schema.json', 'verification/reference-inventory.json'],
]) {
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'))
  const data = JSON.parse(fs.readFileSync(dataPath, 'utf8'))
  const validate = ajv.compile(schema)
  assert.ok(validate(data), JSON.stringify((validate.errors || []).slice(0, 10)))
}
console.log('AJV validated bug ledger, invariant registry, and reference inventory')
