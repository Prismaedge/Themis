import { readFileSync } from 'node:fs'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'

const base = new URL('../../', import.meta.url)
const readJson = (path) => JSON.parse(readFileSync(new URL(path, base), 'utf8'))
const readText = (path) => readFileSync(new URL(path, base), 'utf8')

const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false })
addFormats(ajv)
ajv.addSchema(readJson('schemas/observability/v1/activity.schema.json'))
ajv.addSchema(readJson('schemas/observability/v1/security-event.schema.json'))

const browserSensorEvent = readJson('observability/examples/security-event.example.json')
browserSensorEvent.decision.sensor = {
  name: 'themis-browser-sensor', version: '0.2.3', record_type: 'browser_navigation', event_type: 'web_access.connect',
  browser_family: 'Chrome', browser_version: '143.0.0.0',
}
const asyncLabel = {
  schema_version: 'themis.url_label_enrichment.v1', status: 'classified', categories: ['business'],
  provider: 'test-provider', provider_version: 'v1', source: 'management_async_enrichment',
  requested_at: '2026-12-29T00:00:00.000Z', observed_at: '2026-12-29T00:00:01.000Z',
  completed_at: '2026-12-29T00:00:02.000Z', expires_at: '2026-12-29T00:15:00.000Z', attempts: 1, error_class: '',
}
const asyncUrlLabelEvent = readJson('observability/examples/security-event.example.json')
asyncUrlLabelEvent.url_label = structuredClone(asyncLabel)
const asyncUrlLabelV2Event = readJson('observability/examples/security-event-v2.example.json')
asyncUrlLabelV2Event.url_label = structuredClone(asyncLabel)
const invalidAsyncUrlLabelEvent = readJson('observability/examples/security-event.example.json')
invalidAsyncUrlLabelEvent.url_label = { ...structuredClone(asyncLabel), unsafe_evidence: 'not-allowed' }

const validations = [
  {
    name: 'security event example',
    schema: readJson('schemas/observability/v1/security-event.schema.json'),
    instance: readJson('observability/examples/security-event.example.json'),
  },
  {
    name: 'security event browser sensor metadata',
    schema: readJson('schemas/observability/v1/security-event.schema.json'),
    instance: browserSensorEvent,
  },
  {
    name: 'security event asynchronous URL label',
    schema: readJson('schemas/observability/v1/security-event.schema.json'),
    instance: asyncUrlLabelEvent,
  },
  {
    name: 'security event rejects unsafe asynchronous URL label fields',
    schema: readJson('schemas/observability/v1/security-event.schema.json'),
    instance: invalidAsyncUrlLabelEvent,
    valid: false,
  },
  {
    name: 'security event v2 example',
    schema: readJson('schemas/observability/v2/security-event.schema.json'),
    instance: readJson('observability/examples/security-event-v2.example.json'),
  },
  {
    name: 'security event v2 asynchronous URL label',
    schema: readJson('schemas/observability/v2/security-event.schema.json'),
    instance: asyncUrlLabelV2Event,
  },
  {
    name: 'security event v2 metadata-only example',
    schema: readJson('schemas/observability/v2/security-event.schema.json'),
    instance: readJson('observability/examples/security-event-v2-metadata-only.example.json'),
  },
  {
    name: 'security event v2 missing availability state',
    schema: readJson('schemas/observability/v2/security-event.schema.json'),
    instance: readJson('observability/examples/invalid/security-event-v2-missing-state.example.json'),
    valid: false,
  },
  {
    name: 'security event v2 coverage mismatch',
    schema: readJson('schemas/observability/v2/security-event.schema.json'),
    instance: readJson('observability/examples/invalid/security-event-v2-coverage-mismatch.example.json'),
    valid: false,
  },
  {
    name: 'normalized activity example',
    schema: readJson('schemas/observability/v1/activity.schema.json'),
    instance: readJson('observability/examples/activity.example.json'),
  },
  {
    name: 'semantic analysis request example',
    schema: readJson('schemas/observability/v1/semantic-analysis-request.schema.json'),
    instance: readJson('observability/examples/semantic-analysis-request.example.json'),
  },
  {
    name: 'semantic analysis result example',
    schema: readJson('schemas/observability/v1/semantic-analysis-result.schema.json'),
    instance: readJson('observability/examples/semantic-analysis-result.example.json'),
  },
  {
    name: 'AI URL classification suggestion example',
    schema: readJson('schemas/observability/v1/url-classification-result.schema.json'),
    instance: readJson('observability/examples/url-classification-result.example.json'),
  },
  {
    name: 'AI URL classification abstention example',
    schema: readJson('schemas/observability/v1/url-classification-result.schema.json'),
    instance: readJson('observability/examples/url-classification-abstain.example.json'),
  },
  {
    name: 'AI URL classification rejects non-actionable unknown suggestions',
    schema: readJson('schemas/observability/v1/url-classification-result.schema.json'),
    instance: readJson('observability/examples/invalid/url-classification-unknown.example.json'),
    valid: false,
  },
  {
    name: 'AI URL classification rejects false webpage evidence claims',
    schema: readJson('schemas/observability/v1/url-classification-result.schema.json'),
    instance: readJson('observability/examples/invalid/url-classification-false-evidence.example.json'),
    valid: false,
  },
  {
    name: 'Sensor-preferred gateway policy example',
    schema: readJson('schemas/observability/v1/sensor-preferred-gateway-policy.schema.json'),
    instance: readJson('observability/examples/sensor-preferred-gateway-policy.example.json'),
  },
  {
    name: 'sensor gateway lease example',
    schema: readJson('schemas/observability/v1/sensor-gateway-lease.schema.json'),
    instance: readJson('observability/examples/sensor-gateway-lease.example.json'),
  },
  {
    name: 'telemetry metric catalog',
    schema: readJson('schemas/observability/v1/telemetry-metrics.schema.json'),
    instance: readJson('observability/metrics/themis-metrics.json'),
  },
]

let failed = false
for (const { name, schema, instance, valid: expectedValid = true } of validations) {
  const validate = ajv.getSchema(schema.$id) || ajv.compile(schema)
  const actualValid = validate(instance)
  if (actualValid !== expectedValid) {
    failed = true
    console.error(`${name} failed: expected valid=${expectedValid}, actual valid=${actualValid}`)
    for (const error of (validate.errors || []).slice(0, 10)) {
      console.error(`  ${error.instancePath || '/'} ${error.message}`)
    }
  } else {
    console.log(`${name}: ${actualValid ? 'valid' : 'correctly rejected'}`)
  }
}

const catalog = validations.find((item) => item.name === 'telemetry metric catalog').instance
const metricNames = catalog.metrics.map((metric) => metric.name)
const alertNames = catalog.alert_rules.map((rule) => rule.name)
for (const [kind, names] of [['metric', metricNames], ['alert', alertNames]]) {
  const duplicates = names.filter((name, index) => names.indexOf(name) !== index)
  if (duplicates.length) {
    failed = true
    console.error(`duplicate ${kind} names: ${[...new Set(duplicates)].join(', ')}`)
  }
}

const sql = readText('observability/clickhouse/001_analytics.sql')
  .split('\n')
  .filter((line) => !line.trimStart().startsWith('--'))
  .join('\n')
if (/\bredacted_text\b/i.test(sql)) {
  failed = true
  console.error('ClickHouse schema must not contain redacted_text columns')
}

console.log(`${metricNames.length} metrics and ${alertNames.length} alert rules checked`)
if (failed) process.exit(1)
