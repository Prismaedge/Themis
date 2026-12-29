import test from 'node:test'
import assert from 'node:assert/strict'
import { channelPolicies, cloneChannelPolicy, createChannelPolicy, deleteChannelPolicy, moveChannelPolicy, signedChannelPolicies, updateChannelPolicy } from './channel_policies.mjs'

test('standard channel policies default to disabled audit while the HKID Ask rule is explicit', () => {
  const store = {}
  const policies = channelPolicies(store)
  assert.ok(policies.some((policy) => policy.channel === 'browser_upload'))
  assert.ok(policies.filter((policy) => policy.id !== 'hkid-bulk-ask').every((policy) => !policy.enabled && policy.action === 'audit'))
  const hkid = policies.find((policy) => policy.id === 'hkid-bulk-ask')
  assert.equal(hkid.enabled, true)
  assert.equal(hkid.action, 'warn')
  assert.equal(hkid.minimum_match_count, 4)
  assert.equal(hkid.minimum_agent_version, '0.1.24')
  assert.equal(hkid.override_reason_required, false)
  assert.deepEqual(hkid.entity_categories, [])
  assert.deepEqual(hkid.data_type_ids, ['presidio-hkid'])
  const signed = signedChannelPolicies(store)
  const policy = signed.find((item) => item.id === 'browser-uploads')
  assert.equal(policy.action, 'observe')
  assert.equal(policy.name, 'AI browser uploads')
  assert.equal(policy.minimum_agent_version, '0.1.18')
  const signedHKID = signed.find((item) => item.id === 'hkid-bulk-ask')
  assert.equal(signedHKID.action, 'warn')
  assert.equal(signedHKID.minimum_match_count, 4)
  assert.deepEqual(signedHKID.entity_categories, ['HKID'])
})

test('stored HKID Ask rules migrate raw HKID categories to the predefined data type without changing signed detection', () => {
  const existing = channelPolicies({}).find((policy) => policy.id === 'hkid-bulk-ask')
  const store = { channel_policies: [{ ...existing, data_type_ids: [], entity_categories: ['HKID', 'custom_category'] }] }
  const migrated = channelPolicies(store).find((policy) => policy.id === 'hkid-bulk-ask')
  assert.deepEqual(migrated.data_type_ids, ['presidio-hkid'])
  assert.deepEqual(migrated.entity_categories, ['custom_category'])
  const signed = signedChannelPolicies(store).find((policy) => policy.id === 'hkid-bulk-ask')
  assert.deepEqual(signed.entity_categories.sort(), ['custom_category', 'HKID'].sort())
})

test('Paste event rules use the validated paste activity and explicit endpoint compatibility', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Sensitive paste confirmation', channel: 'browser_prompt', rule_type: 'genai', event_type: 'paste', action: 'warn', enabled: true,
    activity_actions: ['paste'], data_type_ids: ['presidio-hkid'], minimum_agent_version: '0.1.25', warning_text: 'Confirm this paste.', override_allowed: true,
  })
  assert.equal(created.event_type, 'paste')
  assert.deepEqual(created.activity_actions, ['paste'])
  assert.equal(created.minimum_agent_version, '0.1.25')
  assert.deepEqual(signedChannelPolicies(store).find((policy) => policy.id === created.id).entity_categories, ['HKID'])
})

test('Event Type edits update the channel and activity together without changing priority', () => {
  const store = {}
  const before = channelPolicies(store).find((policy) => policy.id === 'browser-prompts')
  const updated = updateChannelPolicy(store, 'browser-prompts', { channel: 'browser_upload', event_type: 'file_upload', activity_actions: ['upload'] })
  assert.equal(updated.channel, 'browser_upload')
  assert.equal(updated.event_type, 'file_upload')
  assert.deepEqual(updated.activity_actions, ['upload'])
  assert.equal(updated.priority, before.priority)
  assert.throws(() => updateChannelPolicy(store, 'browser-prompts', { channel: 'unknown', event_type: 'prompt' }), /channel/)
  assert.equal(channelPolicies(store).find((policy) => policy.id === 'browser-prompts').channel, 'browser_upload')
})

test('Access Control destination edits accept null secure-only settings from the full editor payload', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Outlook navigation audit', channel: 'web_access', event_type: 'access', action: 'audit', enabled: true,
    activity_actions: ['connect'], destinations: ['outlook.office.com'],
  })
  const updated = updateChannelPolicy(store, created.id, {
    destinations: ['outlook.office.com', 'outlook.office365.com'],
    safe_search: null,
    search_reputation: null,
    incognito_mode: 'none',
  })
  assert.deepEqual(updated.destinations, ['outlook.office.com', 'outlook.office365.com'])
  assert.equal(updated.safe_search, null)
  assert.equal(updated.search_reputation, null)
})

test('minimum match counts persist in signed DLP rules and reject unsafe values', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Bulk identity confirmation', channel: 'browser_prompt', action: 'warn', enabled: true,
    entity_categories: ['HKID'], minimum_match_count: 4, minimum_agent_version: '0.1.24',
    warning_text: 'Confirm this bulk identity submission.', override_allowed: true, override_reason_required: false,
  })
  assert.equal(created.minimum_match_count, 4)
  assert.equal(signedChannelPolicies(store).find((policy) => policy.id === created.id).minimum_match_count, 4)
  for (const value of [0, -1, 1001, 1.5, '4']) {
    assert.throws(() => updateChannelPolicy(store, created.id, { minimum_match_count: value }), /minimum_match_count/)
  }
  const updated = updateChannelPolicy(store, created.id, { minimum_match_count: 3, minimum_agent_version: '0.1.24' })
  assert.equal(updated.minimum_match_count, 3)
  assert.throws(() => updateChannelPolicy(store, created.id, { minimum_agent_version: 'next' }), /minimum agent version/)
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


test('web access and file extension policies are signed with normalized scopes', () => {
  const store = {}
  const web = updateChannelPolicy(store, 'web-access', { enabled: true, action: 'block', activity_actions: ['connect'], destinations: ['*.example.com', 'https://safe.example.com/private/*'], risk_categories: ['GAMBLING', 'unknown'] })
  assert.equal(web.channel, 'web_access')
  assert.equal(web.minimum_agent_version, '0.1.22')
  assert.deepEqual(web.risk_categories, ['gambling', 'unknown'])
  assert.deepEqual(web.destinations, ['*.example.com', 'https://safe.example.com/private/*'])
  const download = updateChannelPolicy(store, 'browser-downloads', { enabled: true, action: 'block', activity_actions: ['download'], file_extensions: ['.EXE', '.msi'] })
  assert.deepEqual(download.file_extensions, ['.exe', '.msi'])
  assert.throws(() => updateChannelPolicy(store, 'browser-downloads', { file_extensions: ['exe'] }), /file extension/)
  assert.equal(signedChannelPolicies(store).find((policy) => policy.id === 'web-access').action, 'block')
})


test('ordered policy migration is stable and clone, move, and delete control priority', () => {
  const store = {}
  const initial = channelPolicies(store)
  assert.deepEqual(initial.map((policy) => policy.priority), initial.map((_, index) => index + 1))
  assert.deepEqual(channelPolicies(store).map((policy) => policy.id), initial.map((policy) => policy.id))
  const created = createChannelPolicy(store, { name: 'Ordered custom rule', channel: 'web_access', action: 'block', enabled: true, destinations: ['*.example.com'] })
  assert.equal(created.priority, initial.length + 1)
  const cloned = cloneChannelPolicy(store, created.id, 'above')
  const afterClone = channelPolicies(store)
  assert.equal(afterClone[afterClone.findIndex((policy) => policy.id === created.id) - 1].id, cloned.id)
  const moved = moveChannelPolicy(store, cloned.id, 'down')
  assert.equal(moved.findIndex((policy) => policy.id === cloned.id), moved.findIndex((policy) => policy.id === created.id) + 1)
  const signed = signedChannelPolicies(store)
  assert.deepEqual(signed.map((policy) => policy.priority), signed.map((_, index) => index + 1))
  assert.equal(deleteChannelPolicy(store, cloned.id), true)
  assert.equal(deleteChannelPolicy(store, 'browser-uploads'), false)
  assert.equal(signedChannelPolicies(store).some((policy) => policy.id === cloned.id), false)
})

test('targeted capability move skips unrelated hidden channel rules', () => {
  const store = {}
  const first = createChannelPolicy(store, { name: 'First DLP', channel: 'browser_upload', action: 'audit', enabled: false })
  const middle = createChannelPolicy(store, { name: 'Unrelated access', channel: 'web_access', action: 'audit', enabled: false })
  const second = createChannelPolicy(store, { name: 'Second DLP', channel: 'browser_upload', action: 'audit', enabled: false })
  const moved = moveChannelPolicy(store, second.id, 'up', first.id)
  const ids = moved.map((policy) => policy.id)
  assert.ok(ids.indexOf(second.id) < ids.indexOf(first.id))
  assert.ok(ids.indexOf(first.id) < ids.indexOf(middle.id))
})


test('multi-event logical rules fan out into exact signed scopes with stable identities and file-filter isolation', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Combined sensitive activity', channel: 'browser_prompt', rule_type: 'genai', event_type: 'prompt',
    event_types: ['prompt', 'file_upload', 'file_download', 'paste'], action: 'warn', enabled: true,
    activity_actions: ['submit'], entity_categories: ['HKID'], file_extensions: ['.pdf'], minimum_agent_version: '0.1.25',
    warning_text: 'Confirm this sensitive activity.', override_allowed: true, override_reason_required: false,
  })
  assert.deepEqual(created.event_types, ['prompt', 'file_upload', 'file_download', 'paste'])
  assert.equal(created.signed_policy_ids[0], created.id)
  assert.equal(new Set(created.signed_policy_ids).size, 4)
  const signed = signedChannelPolicies(store)
  const scopes = created.signed_policy_ids.map((id) => signed.find((policy) => policy.id === id))
  assert.deepEqual(scopes.map((policy) => ({ channel: policy.channel, event_type: policy.event_type, activity: policy.activity_actions, files: policy.file_extensions })), [
    { channel: 'browser_prompt', event_type: 'prompt', activity: ['submit'], files: [] },
    { channel: 'browser_upload', event_type: 'file_upload', activity: ['upload'], files: ['.pdf'] },
    { channel: 'browser_download', event_type: 'file_download', activity: ['download'], files: ['.pdf'] },
    { channel: 'browser_prompt', event_type: 'paste', activity: ['paste'], files: [] },
  ])
  assert.ok(scopes.every((policy) => policy.minimum_agent_version === '0.1.25'))
  assert.deepEqual(signed.map((policy) => policy.priority), signed.map((_, index) => index + 1))
  assert.equal(new Set(signed.map((policy) => policy.id)).size, signed.length)
  const wirePolicies = JSON.parse(JSON.stringify(signed))
  assert.ok(wirePolicies.every((policy) => !('event_types' in policy) && !('signed_policy_ids' in policy)))
  const single = updateChannelPolicy(store, created.id, { event_types: ['prompt'], file_extensions: [], file_profile_id: '' })
  assert.deepEqual(single.event_types, ['prompt'])
  assert.deepEqual(single.signed_policy_ids, [created.id])
  assert.throws(() => updateChannelPolicy(store, created.id, { event_types: [] }), /at least one event type/)
})


test('Copy event scopes use the validated copy activity and expanded agent contract', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Copy sensitive text', channel: 'browser_prompt', rule_type: 'genai', event_type: 'prompt', event_types: ['prompt', 'copy'],
    action: 'warn', enabled: true, activity_actions: ['submit'], data_type_ids: ['presidio-hkid'], minimum_agent_version: '0.1.26',
    warning_text: 'Confirm this copy action.', override_allowed: true,
  })
  const signed = signedChannelPolicies(store)
  const copy = signed.find((policy) => policy.id === created.signed_policy_ids[1])
  assert.equal(copy.channel, 'browser_prompt')
  assert.equal(copy.event_type, 'copy')
  assert.deepEqual(copy.activity_actions, ['copy'])
  assert.equal(copy.minimum_agent_version, '0.1.26')
  assert.deepEqual(copy.entity_categories, ['HKID'])
})


test('Secure Browsing settings and per-rule logging are signed and validated', () => {
  const store = {}
  const created = createChannelPolicy(store, {
    name: 'Corporate password protection', channel: 'password_reuse', rule_type: 'browsing', event_type: 'password_reuse', action: 'warn', enabled: true,
    activity_actions: ['submit'], protected_destinations: ['login.corp.example'], exclusions: ['trusted.example'],
    protected_asset_ids: [], excluded_asset_ids: [], safe_search: true, search_reputation: true, incognito_mode: 'disable', logging_enabled: false,
    minimum_agent_version: '0.1.26', warning_text: 'Protected password reuse detected.', override_allowed: true,
  })
  assert.equal(created.safe_search, true)
  assert.equal(created.search_reputation, true)
  assert.equal(created.incognito_mode, 'disable')
  assert.equal(created.logging_enabled, false)
  const signed = signedChannelPolicies(store).find((policy) => policy.id === created.id)
  assert.deepEqual(signed.protected_destinations, ['login.corp.example'])
  assert.deepEqual(signed.exclusions, ['trusted.example'])
  assert.throws(() => updateChannelPolicy(store, created.id, { incognito_mode: 'sometimes' }), /incognito/)
  assert.throws(() => updateChannelPolicy(store, created.id, { safe_search: 'yes' }), /safe_search/)
  assert.throws(() => updateChannelPolicy(store, created.id, { channel: 'browser_prompt', event_type: 'prompt' }), /secure browsing settings/)
})


test('Access Control file actions fan out into independent signed upload and download scopes', () => {
  const store = { file_profiles: [{ id: 'documents', name: 'Documents', description: '', file_extensions: ['.pdf'], unsupported_files: 'allow', maximum_file_size_mb: 10, size_exceeded_upload: 'block', size_exceeded_download: 'allow', inspection_error_upload: 'block', inspection_error_download: 'allow', comments: '' }] }
  const created = createChannelPolicy(store, {
    name: 'Research site file controls', channel: 'web_access', rule_type: 'access', event_type: 'access', event_types: ['access', 'file_upload', 'file_download'], action: 'warn', enabled: true,
    activity_actions: ['connect'], access_upload_action: 'audit', access_download_action: 'block', file_profile_id: 'documents', minimum_agent_version: '0.1.26', warning_text: 'Confirm access', override_allowed: true,
  })
  const signed = signedChannelPolicies(store).filter((policy) => policy.id === created.id || created.signed_policy_ids.includes(policy.id))
  assert.equal(signed.length, 3)
  assert.equal(signed.find((policy) => policy.event_type === 'access').action, 'warn')
  const upload = signed.find((policy) => policy.event_type === 'file_upload')
  const download = signed.find((policy) => policy.event_type === 'file_download')
  assert.equal(upload.channel, 'browser_upload')
  assert.equal(upload.action, 'observe')
  assert.equal(upload.file_size_limit_bytes, 10 * 1048576)
  assert.equal(upload.upload_size_exceeded, 'block')
  assert.equal(download.channel, 'browser_download')
  assert.equal(download.action, 'block')
  assert.deepEqual(download.file_extensions, ['.pdf'])
  assert.equal(upload.access_upload_action, undefined)
  assert.equal(download.access_download_action, undefined)
})

test('DLP Prevent is distinct from unconditional file Block', () => {
  const store = {}
  const prevented = createChannelPolicy(store, { name: 'Prevent sensitive upload', channel: 'browser_upload', event_type: 'file_upload', action: 'prevent', enabled: true, data_type_ids: ['presidio-hkid'], minimum_agent_version: '0.1.26' })
  assert.equal(prevented.action, 'prevent')
  assert.throws(() => createChannelPolicy(store, { name: 'Invalid access prevent', channel: 'web_access', event_type: 'access', action: 'prevent', enabled: true }), /prevent/)
})
