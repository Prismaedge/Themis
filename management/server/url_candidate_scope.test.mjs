import test from 'node:test'
import assert from 'node:assert/strict'
import { urlClassificationEndpointAllowed, urlClassificationEndpointAllowlistSize } from './url_candidates.mjs'

test('empty, wildcard, and non-matching scopes deny collection', () => {
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', {}), false)
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: '' }), false)
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: '*' }), false)
  assert.equal(urlClassificationEndpointAllowed('OTHERPC', { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: 'NGHKPC1002' }), false)
})

test('one exact endpoint is allowed and excessive configuration fails closed', () => {
  const env = { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: ' NGHKPC1002, NGHKPC1002 ' }
  assert.equal(urlClassificationEndpointAllowed('NGHKPC1002', env), true)
  assert.equal(urlClassificationEndpointAllowlistSize(env), 1)
  const excessive = { THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS: Array.from({ length: 33 }, (_, i) => `PC-${i}`).join(',') }
  assert.equal(urlClassificationEndpointAllowed('PC-1', excessive), false)
  assert.equal(urlClassificationEndpointAllowlistSize(excessive), 0)
})
