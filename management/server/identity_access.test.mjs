import test from 'node:test'
import assert from 'node:assert/strict'
import { channelPolicies, createChannelPolicy, signedChannelPolicies, updateChannelPolicy } from './channel_policies.mjs'
import { deleteIdentityObject, identityAccess, saveIdentityObject, saveManagedApplicationConfig } from './identity_access.mjs'

const user = (name, subject, enabled = true) => ({ name, subject, email: '', phone: '', enabled, comments: '' })
const application = (name) => ({ name, type: 'custom', organization_identifiers: [], main_url: 'https://ai.example.com/', related_urls: ['https://ai-eu.example.com/'], comments: '' })

test('directory groups and managed applications expand into signed endpoint scope', () => {
  const store = {}
  const enabled = saveIdentityObject(store, 'users', user('Enabled Analyst', 'DOMAIN\\enabled'))
  const disabled = saveIdentityObject(store, 'users', user('Disabled Analyst', 'DOMAIN\\disabled', false))
  const group = saveIdentityObject(store, 'groups', { name: 'AI reviewers', description: '', member_ids: [enabled.id, disabled.id, enabled.id], comments: '' })
  const app = saveIdentityObject(store, 'managed-applications', application('Private AI'))
  const policy = createChannelPolicy(store, {
    name: 'Managed AI prompt scope', channel: 'browser_prompt', action: 'audit', enabled: true,
    activity_actions: ['submit'], endpoint_group_ids: [group.id], managed_application_ids: [app.id],
  })
  assert.deepEqual(group.member_ids, [enabled.id, disabled.id])
  const signed = signedChannelPolicies(store).find((item) => item.id === policy.id)
  assert.deepEqual(signed.endpoint_users, ['DOMAIN\\enabled'])
  assert.deepEqual(signed.destinations, ['https://ai.example.com/', 'https://ai-eu.example.com/', 'ai.example.com', 'ai-eu.example.com'])
  assert.deepEqual(channelPolicies(store).find((item) => item.id === policy.id).endpoint_users, [])
  assert.equal(identityAccess(store).managed_applications.some((item) => item.id === 'gemini'), true)
})

test('identity objects enforce unique names subjects and reference-safe deletion', () => {
  const store = {}
  const analyst = saveIdentityObject(store, 'users', user('Analyst', 'DOMAIN\\analyst'))
  assert.throws(() => saveIdentityObject(store, 'users', user('analyst', 'DOMAIN\\other')), /name must be unique/)
  assert.throws(() => saveIdentityObject(store, 'users', user('Other', 'domain\\ANALYST')), /subject must be unique/)
  const group = saveIdentityObject(store, 'groups', { name: 'Reviewers', description: '', member_ids: [analyst.id], comments: '' })
  const app = saveIdentityObject(store, 'managed-applications', application('Private AI'))
  assert.throws(() => saveIdentityObject(store, 'managed-applications', application('Gemini')), /name must be unique/)
  const policy = createChannelPolicy(store, { name: 'Referenced scope', channel: 'browser_prompt', action: 'audit', enabled: true, endpoint_group_ids: [group.id], managed_application_ids: [app.id] })
  assert.throws(() => deleteIdentityObject(store, 'users', analyst.id, []), /member of a group/)
  assert.throws(() => deleteIdentityObject(store, 'groups', group.id, [policy]), /used by/)
  assert.throws(() => deleteIdentityObject(store, 'managed-applications', app.id, [policy]), /used by/)
  updateChannelPolicy(store, policy.id, { endpoint_group_ids: [], managed_application_ids: [] })
  assert.equal(deleteIdentityObject(store, 'groups', group.id, []), true)
  assert.equal(deleteIdentityObject(store, 'managed-applications', app.id, []), true)
  assert.equal(deleteIdentityObject(store, 'users', analyst.id, []), true)
})

test('custom applications enforce count related URL limits and configured identifiers', () => {
  const store = {}
  assert.throws(() => saveIdentityObject(store, 'managed-applications', { ...application('Too many URLs'), related_urls: Array.from({ length: 6 }, (_, index) => `https://ai-${index}.example.com/`) }), /limit is 5/)
  for (let index = 0; index < 10; index += 1) {
    saveIdentityObject(store, 'managed-applications', { ...application(`Private AI ${index}`), main_url: `https://ai-${index}.example.com/`, related_urls: [] })
  }
  assert.throws(() => saveIdentityObject(store, 'managed-applications', application('Eleventh application')), /limit reached/)
  const configured = saveManagedApplicationConfig(store, 'gemini', ['example.com', 'tenant-123', 'example.com'])
  assert.deepEqual(configured.organization_identifiers, ['example.com', 'tenant-123'])
  assert.equal(saveManagedApplicationConfig(store, 'unknown', []), null)
})


test('web, social, and cloud managed applications migrate with explicit kinds', () => {
  const store = {}
  const applications = identityAccess(store).managed_applications
  assert.equal(applications.find((item) => item.id === 'gmail').application_kind, 'web')
  assert.equal(applications.find((item) => item.id === 'outlook').application_kind, 'web')
  assert.equal(applications.find((item) => item.id === 'facebook').application_kind, 'social')
  assert.equal(applications.find((item) => item.id === 'onedrive').application_kind, 'cloud')
  assert.equal(applications.find((item) => item.id === 'google_drive').application_kind, 'cloud')
  assert.equal(applications.find((item) => item.id === 'gemini').application_kind, 'genai')
  const existing = store.connection_profiles.filter((profile) => ['copilot', 'gemini', 'deepseek', 'kimi', 'grok'].includes(profile.id))
  const migrated = identityAccess({ connection_profiles: existing }).managed_applications
  assert.ok(migrated.some((item) => item.id === 'google_drive'))
})
