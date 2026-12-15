import test from 'node:test'
import assert from 'node:assert/strict'
import { browserObjects, deleteBrowserObject, saveBrowserObject } from './browser_objects.mjs'
import { createChannelPolicy, signedChannelPolicies, updateChannelPolicy } from './channel_policies.mjs'

test('browser objects expand into signed enforcement fields and protect references', () => {
  const store = { channel_policies: [], channel_policy_order: [] }
  const asset = saveBrowserObject(store, 'internal-assets', { name: 'Research sites', entries: ['example.com', 'https://research.example/path'], include_subdomains: true, comments: 'Synthetic asset' })
  const dataType = saveBrowserObject(store, 'data-types', { name: 'Customer identities', category: 'PII', match_categories: ['pii', 'customer_data'] })
  const profile = saveBrowserObject(store, 'file-profiles', { name: 'Documents', description: 'Document restrictions', file_extensions: ['.pdf', '.docx'], unsupported_files: 'block' })
  const policy = createChannelPolicy(store, {
    name: 'Prevent research uploads', channel: 'browser_upload', rule_type: 'genai', event_type: 'file_upload', action: 'block', enabled: true,
    internal_asset_ids: [asset.id], data_type_ids: [dataType.id], file_profile_id: profile.id, comments: 'Synthetic rule',
  })
  const signed = signedChannelPolicies(store).find((item) => item.id === policy.id)
  assert.deepEqual(signed.destinations.sort(), ['*.example.com', 'example.com', 'https://research.example/path'].sort())
  assert.deepEqual(signed.entity_categories.sort(), ['customer_data', 'pii'])
  assert.deepEqual(signed.file_extensions.sort(), ['.docx', '.pdf', '.unsupported'])
  assert.equal(signed.comments, 'Synthetic rule')
  assert.throws(() => deleteBrowserObject(store, 'internal-assets', asset.id, [policy]), /object is used by/)
  assert.throws(() => saveBrowserObject(store, 'internal-assets', { name: 'research sites', entries: [] }), /unique/)
  assert.equal(saveBrowserObject(store, 'data-types', { name: 'PII override' }, 'pii'), null)
  updateChannelPolicy(store, policy.id, { internal_asset_ids: [], data_type_ids: [], file_profile_id: '' })
  const current = signedChannelPolicies(store).find((item) => item.id === policy.id)
  assert.equal(deleteBrowserObject(store, 'internal-assets', asset.id, [current]), true)
  assert.equal(deleteBrowserObject(store, 'data-types', dataType.id, [current]), true)
  assert.equal(deleteBrowserObject(store, 'file-profiles', profile.id, [current]), true)
})

test('built-in data type catalog is available without custom objects', () => {
  const objects = browserObjects({})
  assert.ok(objects.data_types.some((item) => item.id === 'pii' && !item.custom))
  assert.deepEqual(objects.internal_assets, [])
  assert.deepEqual(objects.file_profiles, [])
})

test('built-in data type duplicates are editable independent custom objects', () => {
  const store = {}
  const original = browserObjects(store).data_types.find((item) => item.id === 'pii')
  const copy = saveBrowserObject(store, 'data-types', {
    name: `${original.name} Copy`, category: original.category, match_categories: [...original.match_categories],
    description: 'Editable PII derivative', source_id: original.id, comments: 'Synthetic duplicate',
  })
  assert.equal(copy.custom, true)
  assert.equal(copy.source_id, 'pii')
  assert.equal(copy.description, 'Editable PII derivative')
  assert.deepEqual(copy.match_categories, ['pii', 'personal_data'])
  assert.equal(browserObjects(store).data_types.find((item) => item.id === 'pii').custom, false)
  const edited = saveBrowserObject(store, 'data-types', { ...copy, match_categories: ['financial_data'], description: 'Changed only the copy' }, copy.id)
  assert.deepEqual(edited.match_categories, ['financial_data'])
  assert.deepEqual(browserObjects(store).data_types.find((item) => item.id === 'pii').match_categories, ['pii', 'personal_data'])
  assert.throws(() => saveBrowserObject(store, 'data-types', { name: 'Invalid lineage', match_categories: ['pii'], source_id: 'invalid id' }), /source data type ID/)
})
