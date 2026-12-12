import assert from 'node:assert/strict'
import test from 'node:test'
import { defaultConnectionProfiles, signedConnectionProfiles, updateConnectionProfile } from './connection_profiles.mjs'

test('Copilot profile has targeted Cloudflare and Microsoft authentication bypass', () => {
  const store = {}
  const profiles = signedConnectionProfiles(store)
  const copilot = profiles.find((profile) => profile.id === 'copilot')
  assert.deepEqual(copilot.bypass_domains, ['*.cloudflare.com', '*.microsoftonline.com', 'login.microsoft.com', 'login.live.com', '*.msauth.net', '*.msftauth.net', 'browser.events.data.microsoft.com'])
  assert.deepEqual(copilot.bypass_urls, ['https://*.cloudflare.com/*', 'https://*.microsoftonline.com/*', 'https://login.microsoft.com/*', 'https://login.live.com/*', 'https://*.msauth.net/*', 'https://*.msftauth.net/*', 'https://browser.events.data.microsoft.com/*'])
  for (const provider of ['Gemini', 'DeepSeek', 'Kimi', 'Grok']) {
    const profile = profiles.find((item) => item.provider === provider)
    assert.ok(profile)
    assert.deepEqual(profile.bypass_domains, [])
    assert.deepEqual(profile.bypass_urls, [])
  }
  const gemini = profiles.find((profile) => profile.id === 'gemini')
  assert.equal(gemini.inspection_mode, 'conversation')
  assert.deepEqual(gemini.inspection_domains.slice(0, 2), ['gemini.google.com', 'geminiweb-pa.clients6.google.com'])
})

test('Gemini upload host is included and migrated into signed conversation scope', () => {
  const store = { connection_profiles: [{ id: 'gemini', provider: 'Gemini', enabled: true, inspection_mode: 'conversation', inspection_domains: ['gemini.google.com'], inspection_urls: ['https://gemini.google.com/*'], bypass_domains: [], bypass_urls: [], updated_at: '2026-12-04T00:00:00Z' }] }
  const gemini = signedConnectionProfiles(store).find((profile) => profile.id === 'gemini')
  assert.ok(gemini.inspection_domains.includes('push.clients6.google.com'))
  assert.ok(!gemini.bypass_domains.includes('push.clients6.google.com'))
})

test('existing Copilot profiles add Graph resumable-upload binding without broad SharePoint interception', () => {
  const store = { connection_profiles: [{ id: 'copilot', enabled: true, inspection_mode: 'conversation', inspection_domains: ['copilot.com'], bypass_domains: [], bypass_urls: [] }] }
  const profile = signedConnectionProfiles(store).find((item) => item.id === 'copilot')
  assert.ok(profile.inspection_domains.includes('graph.microsoft.com'))
  assert.ok(!profile.inspection_domains.includes('*.sharepoint.com'))
})

test('Profile updates validate scope and persist enablement', () => {
  const store = {}
  const updated = updateConnectionProfile(store, 'copilot', { enabled: false, bypass_domains: ['*.cloudflare.com', '*.cloudflare.com'] })
  assert.equal(updated.enabled, false)
  assert.deepEqual(updated.bypass_domains, ['*.cloudflare.com', '*.msauth.net', '*.msftauth.net', 'browser.events.data.microsoft.com'])
  assert.throws(() => updateConnectionProfile(store, 'copilot', { bypass_domains: ['*cloudflare.com'] }), /invalid/)
  assert.throws(() => updateConnectionProfile(store, 'copilot', { bypass_urls: ['http://*.cloudflare.com/*'] }), /invalid/)
})
