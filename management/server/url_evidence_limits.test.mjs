import test from 'node:test'
import assert from 'node:assert/strict'
import { DEFAULT_EVIDENCE_MAX_HTML_BYTES, normalizeEvidenceHTMLLimit } from './url_evidence_limits.mjs'

test('evidence HTML limit preserves the default and enforces the 2 MiB ceiling', () => {
  assert.equal(DEFAULT_EVIDENCE_MAX_HTML_BYTES, 1048576)
  assert.equal(normalizeEvidenceHTMLLimit(undefined), 1048576)
  assert.equal(normalizeEvidenceHTMLLimit(262144), 262144)
  assert.equal(normalizeEvidenceHTMLLimit(2097152), 2097152)
  for (const value of [262143, 2097153, 1048576.5, '2097152', null]) assert.throws(() => normalizeEvidenceHTMLLimit(value), /evidence_max_html_bytes/)
})
