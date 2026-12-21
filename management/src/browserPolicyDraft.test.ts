import assert from 'node:assert/strict'
import test from 'node:test'
import { defaultDraft, draftFor, eventOptionFor, policyInput, withEventTypes } from './browserPolicyDraft.ts'
import type { BrowserObjects, ChannelPolicy, IdentityAccess } from './types.ts'

const identity: IdentityAccess = {
  users: [], groups: [],
  managed_applications: [
    { id: 'gemini', name: 'Gemini', type: 'configured', organization_identifiers: [], main_url: 'https://gemini.google.com/*', related_urls: [], comments: '', created_at: '', updated_at: '' },
    { id: 'copilot', name: 'Microsoft Copilot', type: 'configured', organization_identifiers: [], main_url: 'https://copilot.com/chat/*', related_urls: [], comments: '', created_at: '', updated_at: '' },
    { id: 'private-ai', name: 'Private AI', type: 'custom', organization_identifiers: [], main_url: 'https://ai.example.com/', related_urls: [], comments: '', created_at: '', updated_at: '' },
    { id: 'gmail', name: 'Gmail', type: 'configured', application_kind: 'web', organization_identifiers: [], main_url: 'https://mail.google.com/*', related_urls: [], comments: '', created_at: '', updated_at: '' },
  ],
}

const objects: BrowserObjects = {
  internal_assets: [],
  file_profiles: [{ id: 'documents', name: 'Documents', description: '', file_extensions: ['.pdf', '.docx'], unsupported_files: 'block', maximum_file_size_mb: 0, size_exceeded_upload: 'allow', size_exceeded_download: 'allow', inspection_error_upload: 'allow', inspection_error_download: 'allow', comments: '', created_at: '', updated_at: '' }],
  data_types: [{ id: 'presidio-hkid', name: 'HKID', category: 'Personal information', match_categories: ['HKID'], detection: 'Microsoft Presidio', description: '', geography: 'Hong Kong', subcategory: 'Country-specific recognizers', default_mode: 'balanced', source_id: '', custom: false, comments: '', created_at: '', updated_at: '' }],
}

function policy(patch: Partial<ChannelPolicy> = {}): ChannelPolicy {
  return {
    id: 'rule', priority: 1, name: 'Rule', channel: 'browser_prompt', rule_type: 'genai', event_type: 'prompt', enabled: true, action: 'warn',
    activity_actions: ['submit'], entity_categories: [], minimum_match_count: 1, endpoint_users: [], endpoint_groups: [], providers: [], destinations: [], file_extensions: [], risk_categories: [],
    internal_asset_ids: [], data_type_ids: [], file_profile_id: '', comments: '', endpoint_group_ids: [], managed_application_ids: [], extension_ids: [], extension_stores: [], extension_permissions: [],
    warning_text: 'Confirm', policy_url: '', override_allowed: true, override_reason_required: false, minimum_agent_version: '0.1.24', logging_enabled: true, updated_at: '',
    protected_destinations: [], exclusions: [], protected_asset_ids: [], excluded_asset_ids: [], safe_search: null, search_reputation: null, incognito_mode: 'none', access_upload_action: '', access_download_action: '', file_size_limit_bytes: 0, upload_size_exceeded: '', download_size_exceeded: '', upload_inspection_error: '', download_inspection_error: '', ...patch,
  }
}

test('legacy provider scopes become managed application selections without free-text provider entry', () => {
  const draft = draftFor(policy({ providers: ['gemini', 'microsoft_copilot'] }), identity)
  assert.equal(draft.destination_mode, 'managed')
  assert.deepEqual(draft.managed_application_ids, ['gemini', 'copilot'])
  const input = policyInput(draft, 'dlp', identity, objects)
  assert.deepEqual(input.managed_application_ids, ['gemini', 'copilot'])
  assert.deepEqual(input.providers, [])
})

test('Any GenAI includes configured applications but does not implicitly include custom applications', () => {
  const draft = defaultDraft('dlp')
  const input = policyInput(draft, 'dlp', identity, objects)
  assert.deepEqual(input.managed_application_ids, ['gemini', 'copilot'])
  assert.equal(input.managed_application_ids.includes('private-ai'), false)
})

test('selected data types own their detector categories and remove duplicate raw entries', () => {
  const draft = draftFor(policy({ data_type_ids: ['presidio-hkid'], entity_categories: ['HKID', 'custom_category'] }), identity)
  const input = policyInput(draft, 'dlp', identity, objects)
  assert.deepEqual(input.data_type_ids, ['presidio-hkid'])
  assert.deepEqual(input.entity_categories, ['custom_category'])
})

test('File Profile selection replaces inline extensions while legacy values remain preserved without a profile', () => {
  const upload = policy({ channel: 'browser_upload', event_type: 'file_upload', file_extensions: ['.exe'] })
  const legacy = policyInput(draftFor(upload, identity), 'dlp', identity, objects)
  assert.deepEqual(legacy.file_extensions, ['.exe'])
  assert.equal(legacy.file_profile_id, '')
  const draft = draftFor(upload, identity)
  draft.file_profile_id = 'documents'
  const reusable = policyInput(draft, 'dlp', identity, objects)
  assert.deepEqual(reusable.file_extensions, [])
  assert.equal(reusable.file_profile_id, 'documents')
  const promptDraft = withEventTypes(draft, 'dlp', ['prompt'])
  const prompt = policyInput(promptDraft, 'dlp', identity, objects)
  assert.deepEqual(prompt.file_extensions, [])
  assert.equal(prompt.file_profile_id, '')
})

test('Prompt and Paste share a channel but retain distinct activity and release contracts', () => {
  const draft = withEventTypes(defaultDraft('dlp'), 'dlp', ['paste'])
  const option = eventOptionFor('dlp', draft)
  assert.equal(option.channel, 'browser_prompt')
  assert.equal(option.activity, 'paste')
  const input = policyInput(draft, 'dlp', identity, objects)
  assert.equal(input.event_type, 'paste')
  assert.deepEqual(input.activity_actions, ['paste'])
  assert.equal(input.minimum_agent_version, '0.1.25')
})


test('multi-event selection preserves exact scopes and shares file matching only through the logical rule', () => {
  let draft = withEventTypes(defaultDraft('dlp'), 'dlp', ['file_upload', 'prompt', 'paste'])
  draft.file_profile_id = 'documents'
  const input = policyInput(draft, 'dlp', identity, objects)
  assert.deepEqual(input.event_types, ['prompt', 'file_upload', 'paste'])
  assert.equal(input.channel, 'browser_prompt')
  assert.equal(input.event_type, 'prompt')
  assert.deepEqual(input.activity_actions, ['submit'])
  assert.equal(input.file_profile_id, 'documents')
  assert.equal(input.minimum_agent_version, '0.1.26')
  draft = withEventTypes(draft, 'dlp', [])
  assert.deepEqual(draft.event_types, [])
  assert.deepEqual(policyInput(draft, 'dlp', identity, objects).event_types, [])
})


test('Copy and expanded application adapters require agent 0.1.26 without widening Any GenAI', () => {
  const draft = withEventTypes(defaultDraft('dlp'), 'dlp', ['copy'])
  draft.destination_mode = 'managed'
  draft.managed_application_ids = ['gmail']
  const input = policyInput(draft, 'dlp', identity, objects)
  assert.deepEqual(input.event_types, ['copy'])
  assert.deepEqual(input.activity_actions, ['copy'])
  assert.equal(input.minimum_agent_version, '0.1.26')
  const genai = policyInput(defaultDraft('dlp'), 'dlp', identity, objects)
  assert.deepEqual(genai.managed_application_ids, ['gemini', 'copilot'])
  assert.equal(genai.managed_application_ids.includes('gmail'), false)
})


test('Secure Browsing controls and logging survive edit round trips', () => {
  const stored = policy({
    channel: 'password_reuse', rule_type: 'browsing', event_type: 'password_reuse', action: 'warn', logging_enabled: false,
    protected_destinations: ['login.corp.example'], exclusions: ['trusted.example'], protected_asset_ids: ['corp-sso'], excluded_asset_ids: ['partner-sso'],
    safe_search: true, search_reputation: true, incognito_mode: 'disable',
  })
  const input = policyInput(draftFor(stored, identity), 'browsing', identity, objects)
  assert.equal(input.logging_enabled, false)
  assert.deepEqual(input.protected_destinations, ['login.corp.example'])
  assert.deepEqual(input.exclusions, ['trusted.example'])
  assert.deepEqual(input.protected_asset_ids, ['corp-sso'])
  assert.deepEqual(input.excluded_asset_ids, ['partner-sso'])
  assert.equal(input.safe_search, true)
  assert.equal(input.search_reputation, true)
  assert.equal(input.incognito_mode, 'disable')
  assert.equal(input.minimum_agent_version, '0.1.26')
})

test('non-browsing capabilities do not retain unrelated secure settings', () => {
  const input = policyInput(defaultDraft('dlp'), 'dlp', identity, objects)
  assert.deepEqual(input.protected_destinations, [])
  assert.deepEqual(input.exclusions, [])
  assert.equal(input.safe_search, null)
  assert.equal(input.search_reputation, null)
  assert.equal(input.incognito_mode, 'none')
})


test('selected URL category labels persist in Access Control and Secure Browsing drafts', () => {
  for (const capability of ['access', 'browsing'] as const) {
    const draft = defaultDraft(capability)
    draft.risk_categories = 'gambling\nadult_content\nphishing'
    const input = policyInput(draft, capability, identity, objects)
    assert.deepEqual(input.risk_categories, ['gambling', 'adult_content', 'phishing'])
    assert.equal(input.minimum_agent_version, '0.1.26')
  }
})
