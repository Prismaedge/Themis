import test from 'node:test'
import assert from 'node:assert/strict'
import { numbatMetrics } from './numbat_metrics.mjs'

test('Numbat metrics count DLP and entropy without raw content', () => {
  const result = numbatMetrics([{ decision: { sensor: { name: 'numbat', entropy_band: 'high' }, attribution: { provider: 'Gemini' }, findings: [{ source: 'numbat_entropy', kind: 'secret_or_dlp' }] } }])
  assert.equal(result.events, 1)
  assert.equal(result.dlp_findings, 1)
  assert.equal(result.entropy.high, 1)
  assert.deepEqual(result.agents, ['Gemini'])
  assert.ok(!JSON.stringify(result).includes('raw-content'))
})

test('non-Numbat events never enter Numbat metrics', () => {
  const result = numbatMetrics([
    { decision: { sensor: { name: 'other' }, findings: [{ kind: 'secret_or_dlp' }] } },
    { decision: { findings: [{ kind: 'pii' }] } },
  ])
  assert.equal(result.events, 0)
  assert.equal(result.dlp_findings, 0)
})
