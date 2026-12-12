import test from 'node:test'
import assert from 'node:assert/strict'
import { channelPolicies, createChannelPolicy, signedChannelPolicies, updateChannelPolicy } from './channel_policies.mjs'

test('channel policies default to disabled audit and sign safely', () => {
  const store = {}
  const policies = channelPolicies(store)
  assert.ok(policies.some((policy) => policy.channel === 'browser_upload'))
  assert.ok(policies.every((policy) => !policy.enabled && policy.action === 'audit'))
  const signed = signedChannelPolicies(store)
  const policy = signed.find((item) => item.id === 'browser-uploads')
  assert.equal(policy.action, 'observe')
  assert.equal(policy.name, 'AI browser uploads')
  assert.equal(policy.minimum_agent_version, '0.1.18')
})

test('warn policy validates safe warning and override controls', () => {
  const store = {}
  const updated = updateChannelPolicy(store, 'browser-uploads', {
    enabled: true,
    action: 'warn',
    warning_text: 'Sensitive content may leave the approved AI boundary.',
    policy_url: 'https://policy.example.com/ai-dlp',
    override_allowed: true,
    override_reason_required: true,
  })
  assert.equal(updated.action, 'warn')
  assert.equal(updated.override_reason_required, true)
  assert.throws(() => updateChannelPolicy(store, 'browser-uploads', { warning_text: 'bad\ncontrol' }), /warning/)
  assert.throws(() => updateChannelPolicy(store, 'browser-uploads', { policy_url: 'https://user:pass@example.com/policy' }), /policy URL/)
})


test('custom DLP rules persist with safe scope and signed enforcement', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Block customer records to personal AI', channel: 'browser_upload', action: 'block', enabled: true,
    activity_actions: ['upload'], entity_categories: ['customer_data', 'HKID'], providers: ['gemini'], destinations: ['gemini.google.com'],
    warning_text: '', policy_url: '', unexpected: 'not-persisted',
  })
  assert.equal(created.id, 'block-customer-records-to-personal-ai')
  assert.equal(created.enabled, true)
  assert.equal(created.minimum_agent_version, '0.1.18')
  assert.equal(created.unexpected, undefined)
  assert.ok(channelPolicies(store).some((policy) => policy.id === created.id && policy.entity_categories.includes('HKID')))
  assert.equal(signedChannelPolicies(store).find((policy) => policy.id === created.id).action, 'block')
  const duplicate = createChannelPolicy(store, { ...created, name: created.name })
  assert.notEqual(duplicate.id, created.id)
  assert.throws(() => createChannelPolicy(store, { name: '', channel: 'browser_upload', action: 'block' }), /name/)
  assert.throws(() => createChannelPolicy(store, { name: 'Bad channel', channel: 'unknown', action: 'block' }), /channel/)
  assert.throws(() => createChannelPolicy(store, { name: 'Bad action', channel: 'browser_upload', action: 'delete' }), /action/)
})
