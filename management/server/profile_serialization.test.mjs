import assert from 'node:assert/strict'
import test from 'node:test'
import { signedConnectionProfiles } from './connection_profiles.mjs'

test('signed profile field order matches the Go DTO', () => {
  const profile = signedConnectionProfiles({}).find((item) => item.id === 'copilot')
  assert.deepEqual(Object.keys(profile), ['id', 'provider', 'enabled', 'bypass_domains', 'bypass_urls', 'inspection_mode', 'inspection_domains', 'inspection_urls'])
})
