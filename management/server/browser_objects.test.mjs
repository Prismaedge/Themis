import test from 'node:test'
import assert from 'node:assert/strict'
import { browserObjects, deleteBrowserObject, expandPolicyObjects, saveBrowserObject } from './browser_objects.mjs'
import { presidioCatalog } from './presidio_entities.mjs'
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
  assert.equal(new Set(objects.data_types.map((item) => item.id)).size, objects.data_types.length)
  const recognizers = objects.data_types.filter((item) => item.detection === 'Microsoft Presidio')
  assert.equal(recognizers.length, presidioCatalog.length)
  for (const entity of presidioCatalog) {
    assert.ok(recognizers.some((item) => item.match_categories.length === 1 && item.match_categories[0] === entity.name), `missing selectable ${entity.name}`)
  }
  assert.deepEqual(objects.internal_assets, [])
  assert.deepEqual(objects.file_profiles, [])
})

test('predefined recognizers are grouped by geography and detector category without changing policy semantics', () => {
  const objects = browserObjects({})
  const canada = objects.data_types.find((item) => item.id === 'presidio-ca-sin')
  assert.equal(canada.geography, 'Canada')
  assert.equal(canada.category, 'Personal information')
  assert.equal(canada.default_mode, 'strict')
  assert.equal(objects.data_types.find((item) => item.id === 'presidio-us-ssn').geography, 'United States')
  assert.equal(objects.data_types.find((item) => item.id === 'presidio-hkid').geography, 'Hong Kong')
  assert.equal(objects.data_types.find((item) => item.id === 'presidio-credit-card').category, 'Financial information')
  assert.equal(objects.data_types.find((item) => item.id === 'presidio-medical-medication').category, 'Healthcare & PHI')
  assert.equal(objects.data_types.find((item) => item.id === 'presidio-ip-address').category, 'Technical identifiers')
  assert.equal(objects.data_types.find((item) => item.id === 'employee-data').category, 'Business & regulated data')
  const geographies = new Set(objects.data_types.map((item) => item.geography))
  for (const geography of ['Global', 'Canada', 'United States', 'United Kingdom', 'India', 'Singapore', 'Australia', 'Germany', 'South Africa', 'Hong Kong']) {
    assert.ok(geographies.has(geography), `missing geography ${geography}`)
  }
  const expanded = expandPolicyObjects({}, {
    destinations: [], internal_asset_ids: [], data_type_ids: [canada.id], file_profile_id: '', entity_categories: [], file_extensions: [],
  })
  assert.deepEqual(expanded.entity_categories, ['CA_SIN'])
})

test('built-in data type duplicates are editable independent custom objects', () => {
  const store = {}
  const original = browserObjects(store).data_types.find((item) => item.id === 'pii')
  const copy = saveBrowserObject(store, 'data-types', {
    name: `${original.name} Copy`, category: original.category, match_categories: [...original.match_categories],
    description: 'Editable PII derivative', source_id: original.id, comments: 'Synthetic duplicate',
  })
  assert.equal(copy.custom, true)
  assert.equal(copy.geography, 'Custom')
  assert.equal(copy.subcategory, 'Custom groups')
  assert.equal(copy.source_id, 'pii')
  assert.equal(copy.description, 'Editable PII derivative')
  assert.deepEqual(copy.match_categories, ['pii', 'personal_data'])
  assert.equal(browserObjects(store).data_types.find((item) => item.id === 'pii').custom, false)
  const edited = saveBrowserObject(store, 'data-types', { ...copy, match_categories: ['financial_data'], description: 'Changed only the copy' }, copy.id)
  assert.deepEqual(edited.match_categories, ['financial_data'])
  assert.deepEqual(browserObjects(store).data_types.find((item) => item.id === 'pii').match_categories, ['pii', 'personal_data'])
  assert.throws(() => saveBrowserObject(store, 'data-types', { name: 'Invalid lineage', match_categories: ['pii'], source_id: 'invalid id' }), /source data type ID/)
})


test('file profiles sign size limits and directional failure behavior with legacy Open defaults', () => {
  const store = {}
  const legacy = saveBrowserObject(store, 'file-profiles', { name: 'Legacy documents', file_extensions: ['.pdf'], unsupported_files: 'allow' })
  assert.equal(legacy.maximum_file_size_mb, 0)
  assert.equal(legacy.size_exceeded_upload, 'allow')
  assert.equal(legacy.inspection_error_download, 'allow')
  const profile = saveBrowserObject(store, 'file-profiles', {
    name: 'Controlled documents', file_extensions: ['.docx'], unsupported_files: 'block', maximum_file_size_mb: 25,
    size_exceeded_upload: 'block', size_exceeded_download: 'allow', inspection_error_upload: 'allow', inspection_error_download: 'block',
  })
  const expanded = expandPolicyObjects(store, {
    destinations: [], internal_asset_ids: [], data_type_ids: [], file_profile_id: profile.id, entity_categories: [], file_extensions: [],
  })
  assert.equal(expanded.file_size_limit_bytes, 25 * 1048576)
  assert.equal(expanded.upload_size_exceeded, 'block')
  assert.equal(expanded.download_size_exceeded, 'allow')
  assert.equal(expanded.upload_inspection_error, 'allow')
  assert.equal(expanded.download_inspection_error, 'block')
  assert.throws(() => saveBrowserObject(store, 'file-profiles', { name: 'Invalid size', file_extensions: [], unsupported_files: 'allow', maximum_file_size_mb: 1.5 }), /maximum_file_size_mb/)
  assert.throws(() => saveBrowserObject(store, 'file-profiles', { name: 'Invalid failure', file_extensions: [], unsupported_files: 'allow', size_exceeded_upload: 'ask' }), /size_exceeded_upload/)
})
