import test from 'node:test'
import assert from 'node:assert/strict'
import { hasReviewRationale } from './aiUrlReviewValidation.ts'

test('AI URL review submission requires a non-whitespace rationale', () => {
  for (const value of ['', ' ', '   ', '\t']) assert.equal(hasReviewRationale(value), false)
  for (const value of ['Human verified.', ' Human verified. ', '\tHuman verified.']) assert.equal(hasReviewRationale(value), true)
})
