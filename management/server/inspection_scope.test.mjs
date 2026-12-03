import test from 'node:test'
import assert from 'node:assert/strict'
import { signedConnectionProfiles, updateConnectionProfile } from './connection_profiles.mjs'

test('Copilot and Gemini default to targeted conversation inspection', () => {
  const profiles = signedConnectionProfiles({})
  assert.equal(profiles.find((p) => p.id === 'copilot').inspection_mode, 'conversation')
  assert.equal(profiles.find((p) => p.id === 'gemini').inspection_mode, 'conversation')
  for (const id of ['deepseek', 'kimi', 'grok']) assert.equal(profiles.find((p) => p.id === id).inspection_mode, 'discovery')
  assert.ok(profiles.find((p) => p.id === 'copilot').inspection_domains.includes('substrate.office.com'))
  assert.ok(profiles.find((p) => p.id === 'gemini').inspection_domains.includes('geminiweb-pa.clients6.google.com'))
})

test('conversation scope is validated and signed', () => {
  const store = {}
  const profile = updateConnectionProfile(store, 'gemini', { inspection_mode: 'conversation', inspection_domains: ['gemini.google.com'], inspection_urls: ['https://gemini.google.com/*'] })
  assert.equal(profile.inspection_mode, 'conversation')
  assert.throws(() => updateConnectionProfile(store, 'gemini', { inspection_mode: 'everything' }), /discovery or conversation/)
  assert.throws(() => updateConnectionProfile(store, 'gemini', { inspection_urls: ['http://gemini.google.com/*'] }), /invalid/)
  assert.deepEqual(signedConnectionProfiles(store).find((p) => p.id === 'gemini').inspection_domains, ['gemini.google.com', 'geminiweb-pa.clients6.google.com'])
})
