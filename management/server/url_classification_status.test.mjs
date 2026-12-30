import test from 'node:test'
import assert from 'node:assert/strict'
import { buildURLClassificationStatus } from './url_classification_status.mjs'

const env = () => ({
  THEMIS_URL_CLASSIFICATION_ENABLED: '0',
  THEMIS_URL_CLASSIFICATION_FETCH_ENABLED: '0',
  THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'NGHKPC1002',
  THEMIS_URL_CLASSIFICATION_MODEL_URL: 'https://vllm.internal:8443',
  THEMIS_URL_CLASSIFICATION_MODEL: 'Qwen/Qwen3-4B-Instruct-2507',
  THEMIS_URL_CLASSIFICATION_MODEL_TOKEN: 'synthetic-token-value',
})

test('configured model exposes only ID and protocol with bounded job metadata', () => {
  const status = buildURLClassificationStatus({
    env: env(), evidence: { enabled: false, status: 'disabled' },
    broker: { summary: () => ({ pending: 2, active: 1, queued: 1, workers: 2, max_pending: 1000, last_error_class: '' }) },
  })
  assert.equal(status.model.configured, true)
  assert.equal(status.model.model_version, 'Qwen/Qwen3-4B-Instruct-2507')
  assert.equal(status.model.endpoint_protocol, 'https')
  assert.equal(status.collection.allowlisted_endpoints, 1)
  assert.equal(status.jobs.pending, 2)
  assert.equal(status.jobs.active, 1)
  assert.equal(JSON.stringify(status).includes('vllm.internal'), false)
  assert.equal(JSON.stringify(status).includes('synthetic-token-value'), false)
})

test('unsafe, incomplete, and malformed model configuration fails closed', () => {
  for (const patch of [
    { THEMIS_URL_CLASSIFICATION_MODEL_URL: 'http://vllm.internal:8000' },
    { THEMIS_URL_CLASSIFICATION_MODEL_URL: 'https://user:pass@vllm.internal/' },
    { THEMIS_URL_CLASSIFICATION_MODEL_URL: 'not a url' },
    { THEMIS_URL_CLASSIFICATION_MODEL_TOKEN: '' },
    { THEMIS_URL_CLASSIFICATION_MODEL: '' },
  ]) {
    const status = buildURLClassificationStatus({ env: { ...env(), ...patch }, evidence: { enabled: false, status: 'disabled' } })
    assert.equal(status.model.configured, false)
    assert.equal(status.model.model_version, '')
  }
})

test('disabled defaults are inert and contain no secrets', () => {
  const status = buildURLClassificationStatus({ env: {}, evidence: { enabled: false, status: 'disabled' } })
  assert.deepEqual(status.collection, { enabled: false, allowlisted_endpoints: 0 })
  assert.deepEqual(status.worker, { enabled: false })
  assert.deepEqual(status.evidence, { enabled: false, status: 'disabled' })
  assert.deepEqual(status.model, { configured: false, model_version: '', endpoint_protocol: '' })
  assert.equal(status.jobs.pending, 0)
  assert.equal(status.jobs.active, 0)
})
