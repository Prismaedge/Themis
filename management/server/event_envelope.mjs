import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'

const directory = path.dirname(fileURLToPath(import.meta.url))
const readSchema = (relative) => JSON.parse(readFileSync(path.resolve(directory, relative), 'utf8'))
const v1Schema = readSchema('../../schemas/observability/v1/security-event.schema.json')
const activitySchema = readSchema('../../schemas/observability/v1/activity.schema.json')
const v2Schema = readSchema('../../schemas/observability/v2/security-event.schema.json')
const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false })
addFormats(ajv)
ajv.addSchema(activitySchema)
ajv.addSchema(v1Schema)
const validateV2 = ajv.compile(v2Schema)

function invalidEnvelope() {
  const error = new Error('invalid security event envelope')
  error.statusCode = 400
  return error
}

export function normalizeSecurityEvent(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw invalidEnvelope()
  const version = input.schema_version
  if (version === undefined) return { event: input, sourceVersion: 'legacy' }
  if (version === 'themis.security_event.v1') return { event: input, sourceVersion: 'v1' }
  if (version !== 'themis.security_event.v2' || !validateV2(input)) throw invalidEnvelope()
  return { event: input, sourceVersion: 'v2' }
}
