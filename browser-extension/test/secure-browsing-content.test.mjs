import test from 'node:test'
import assert from 'node:assert/strict'
import { destinationMatches } from '../src/secure-browsing-content.js'

test('protected domain matching supports domains, subdomains, and explicit wildcards', () => {
  assert.equal(destinationMatches(['login.corp.example'], 'https://login.corp.example/signin'), true)
  assert.equal(destinationMatches(['corp.example'], 'https://login.corp.example/signin'), true)
  assert.equal(destinationMatches(['*.corp.example'], 'https://login.corp.example/signin'), true)
  assert.equal(destinationMatches(['corp.example'], 'https://corp.example.attacker.test/'), false)
  assert.equal(destinationMatches(['https://sso.corp.example/*'], 'https://sso.corp.example/login'), true)
  assert.equal(destinationMatches([], 'https://example.com/'), false)
})

import { riskyVerdictCategory } from '../src/search-reputation-content.js'

test('search annotations require a verified risky provider verdict', () => {
  assert.equal(riskyVerdictCategory({ status: 'verified', categories: ['phishing'] }), 'phishing')
  assert.equal(riskyVerdictCategory({ status: 'verified', categories: ['LOW_REPUTATION'] }), 'low_reputation')
  assert.equal(riskyVerdictCategory({ status: 'unknown', categories: ['malicious'] }), '')
  assert.equal(riskyVerdictCategory({ status: 'verified', categories: ['business'] }), '')
})
