import test from 'node:test'
import assert from 'node:assert/strict'
import { canonicalReviewedCategories, normalizeReviewedComment, normalizeReviewedDestination, parseReviewedCSV } from './reviewed_url_validation.mjs'

test('host-only normalization strips private URL parts and rejects unsafe destinations', () => {
  assert.deepEqual(normalizeReviewedDestination(' HTTPS://Example.COM:443/path?q=secret#fragment '), { host: 'example.com', url_scope: 'host' })
  assert.equal(normalizeReviewedDestination('https://bücher.example/').host, 'xn--bcher-kva.example')
  assert.equal(normalizeReviewedDestination('https://intranet/', true).host, 'intranet')
  for (const value of ['file:///etc/passwd', 'https://user:pass@example.com/', 'https://127.0.0.1/', 'https://[::1]/', 'https://intranet/']) assert.throws(() => normalizeReviewedDestination(value))
})

test('reviewed categories are canonical, bounded, and never unknown', () => {
  assert.deepEqual(canonicalReviewedCategories(['gambling', 'adult_content', 'gambling']), ['gambling', 'adult_content'])
  assert.throws(() => canonicalReviewedCategories(['unknown']), /not reviewable/)
  assert.throws(() => canonicalReviewedCategories(['not-a-category']), /canonical/)
  assert.throws(() => canonicalReviewedCategories([]), /1–16/)
  assert.equal(normalizeReviewedComment('  Reviewed by security  '), 'Reviewed by security')
  assert.throws(() => normalizeReviewedComment('bad\ncomment'), /comment/)
})

test('CSV parser handles quotes, aliases, CRLF, and multi-label rows', () => {
  const rows = parseReviewedCSV('url,category,comment\r\nhttps://bet.hkjc.com/zh/,gambling,"HKJC, reviewed"\r\nhttps://example.com/,news|business,Second\r\n')
  assert.deepEqual(rows, [
    { row: 2, url: 'https://bet.hkjc.com/zh/', categories: ['gambling'], comment: 'HKJC, reviewed' },
    { row: 3, url: 'https://example.com/', categories: ['news', 'business'], comment: 'Second' },
  ])
  assert.throws(() => parseReviewedCSV('url,categories,comment\nhttps://example.com/,unknown,x'), /not reviewable/)
  assert.throws(() => parseReviewedCSV('url,categories,comment\n"unterminated'), /quote/)
})
