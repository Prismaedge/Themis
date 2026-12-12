import assert from 'node:assert/strict'
import test from 'node:test'
import { signedConnectionProfiles, updateConnectionProfile } from './connection_profiles.mjs'

const mandatory = ['*.cloudflare.com', '*.msauth.net', '*.msftauth.net', 'browser.events.data.microsoft.com']

test('existing Copilot profiles migrate mandatory TLS bypass with a new signed version', () => {
  const store = { connection_profiles: [{ id: 'copilot', provider: 'Microsoft Copilot', enabled: false, bypass_domains: [], bypass_urls: [], updated_at: '2020-01-01T00:00:00.000Z' }] }
  const [profile] = signedConnectionProfiles(store)
  assert.ok(Date.parse(store.connection_profiles[0].updated_at) > Date.parse('2020-01-01T00:00:00.000Z'))
  assert.deepEqual(profile.bypass_domains, mandatory)
  assert.deepEqual(profile.bypass_urls, ['https://*.cloudflare.com/*', 'https://*.msauth.net/*', 'https://*.msftauth.net/*', 'https://browser.events.data.microsoft.com/*'])
  assert.equal(profile.inspection_mode, 'conversation')
  assert.ok(profile.inspection_domains.includes('substrate.office.com'))
  assert.ok(profile.inspection_domains.includes('go.trouter.skype.com'))
  assert.ok(profile.inspection_urls.includes('https://copilot.com/chat/*'))
  const version = store.connection_profiles[0].updated_at
  signedConnectionProfiles(store)
  assert.equal(store.connection_profiles[0].updated_at, version, 'migration must be idempotent')
  const updated = updateConnectionProfile(store, 'copilot', { bypass_domains: [], bypass_urls: [] })
  assert.deepEqual(updated.bypass_domains, mandatory, 'mandatory domains cannot be removed through the console')
})

test('existing Gemini conversation profiles migrate the processSession backend without broadening discovery', () => {
  const store = { connection_profiles: [
    { id: 'gemini', provider: 'Gemini', enabled: true, inspection_mode: 'conversation', inspection_domains: ['gemini.google.com', 'aistudio.google.com'], inspection_urls: ['https://gemini.google.com/*'], bypass_domains: [], bypass_urls: [], updated_at: '2020-01-01T00:00:00.000Z' },
    { id: 'deepseek', provider: 'DeepSeek', enabled: true, inspection_mode: 'discovery', inspection_domains: ['chat.deepseek.com'], inspection_urls: [], bypass_domains: [], bypass_urls: [], updated_at: '2020-01-01T00:00:00.000Z' },
  ] }
  const profiles = signedConnectionProfiles(store)
  assert.deepEqual(profiles.find((profile) => profile.id === 'gemini').inspection_domains, ['gemini.google.com', 'aistudio.google.com', 'geminiweb-pa.clients6.google.com', 'push.clients6.google.com'])
  assert.deepEqual(profiles.find((profile) => profile.id === 'deepseek').inspection_domains, ['chat.deepseek.com'])
  assert.ok(Date.parse(store.connection_profiles[0].updated_at) > Date.parse('2020-01-01T00:00:00.000Z'))
  const version = store.connection_profiles[0].updated_at
  signedConnectionProfiles(store)
  assert.equal(store.connection_profiles[0].updated_at, version, 'Gemini migration must be idempotent')
})
