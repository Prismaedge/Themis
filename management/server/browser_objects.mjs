import { presidioCatalog } from './presidio_entities.mjs'

const kinds = new Set(['internal-assets', 'file-profiles', 'data-types'])
const idPattern = /^[a-z0-9-]+$/

function safeText(value, maximum, label) {
  if (typeof value !== 'string' || value.length > maximum || /[\x00\r\n]/.test(value)) throw new Error(`invalid ${label}`)
  return value.trim()
}

function textList(value, label, maximum = 128) {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`)
  return [...new Set(value.map((item) => safeText(item, maximum, label)).filter(Boolean).slice(0, 64))]
}

function extensionList(value) {
  const extensions = textList(value, 'file extension').map((item) => item.toLowerCase())
  for (const extension of extensions) {
    if (!/^\.[a-z0-9][a-z0-9+_-]{0,15}$/.test(extension)) throw new Error('invalid file extension')
  }
  return extensions
}

function slug(value) {
  return value.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'object'
}

function uniqueID(store, collection, name, builtin = []) {
  const base = slug(name)
  const used = new Set([...(store[collection] || []).map((item) => item.id), ...builtin.map((item) => item.id)])
  let id = base
  for (let suffix = 2; used.has(id); suffix++) id = `${base.slice(0, 52)}-${suffix}`
  return id
}

function normalizeAsset(input) {
  return {
    id: input.id,
    name: safeText(input.name, 128, 'asset name'),
    entries: textList(input.entries || [], 'asset entry', 512),
    include_subdomains: input.include_subdomains === true,
    comments: safeText(input.comments || '', 500, 'asset comments'),
    created_at: input.created_at || '',
    updated_at: input.updated_at || '',
  }
}

function normalizeFileProfile(input) {
  if (!['allow', 'block'].includes(input.unsupported_files)) throw new Error('unsupported_files must be allow or block')
  const maximumSize = input.maximum_file_size_mb ?? 0
  if (!Number.isInteger(maximumSize) || maximumSize < 0 || maximumSize > 1048576) throw new Error('maximum_file_size_mb must be an integer from 0 to 1048576')
  const failures = {}
  for (const key of ['size_exceeded_upload', 'size_exceeded_download', 'inspection_error_upload', 'inspection_error_download']) {
    failures[key] = input[key] || 'allow'
    if (!['allow', 'block'].includes(failures[key])) throw new Error(`${key} must be allow or block`)
  }
  return {
    id: input.id,
    name: safeText(input.name, 128, 'file profile name'),
    description: safeText(input.description || '', 500, 'file profile description'),
    file_extensions: extensionList(input.file_extensions || []),
    unsupported_files: input.unsupported_files,
    maximum_file_size_mb: maximumSize,
    ...failures,
    comments: safeText(input.comments || '', 500, 'file profile comments'),
    created_at: input.created_at || '',
    updated_at: input.updated_at || '',
  }
}

function normalizeDataType(input) {
  const sourceID = safeText(input.source_id || '', 64, 'source data type ID')
  if (sourceID && !idPattern.test(sourceID)) throw new Error('invalid source data type ID')
  return {
    id: input.id,
    name: safeText(input.name, 128, 'data type name'),
    category: safeText(input.category || 'Custom', 128, 'data type category'),
    match_categories: textList(input.match_categories || [], 'match category'),
    detection: 'Existing detector categories',
    description: safeText(input.description || '', 1000, 'data type description'),
    geography: safeText(input.geography || 'Custom', 64, 'data type geography'),
    subcategory: safeText(input.subcategory || 'Custom groups', 64, 'data type subcategory'),
    default_mode: safeText(input.default_mode || '', 16, 'data type default mode'),
    source_id: sourceID,
    custom: true,
    comments: safeText(input.comments || '', 500, 'data type comments'),
    created_at: input.created_at || '',
    updated_at: input.updated_at || '',
  }
}

const geographyByPrefix = {
  US: 'United States', UK: 'United Kingdom', ES: 'Spain', PL: 'Poland', SG: 'Singapore', AU: 'Australia',
  IN: 'India', FI: 'Finland', KR: 'South Korea', NG: 'Nigeria', PH: 'Philippines', CA: 'Canada', SE: 'Sweden',
  ZA: 'South Africa', TH: 'Thailand', TR: 'Türkiye', DE: 'Germany',
}
const recognizerAcronyms = new Set([
  'US', 'UK', 'ID', 'SSN', 'NHS', 'NINO', 'NRIC', 'FIN', 'UEN', 'ABN', 'ACN', 'TFN', 'PAN', 'AADHAAR',
  'GSTIN', 'FRN', 'BRN', 'RRN', 'NIN', 'TIN', 'UMID', 'SIN', 'VAT', 'TNIN', 'KFZ', 'PLZ', 'NIF', 'NIE',
  'PESEL', 'NPI', 'MBI', 'ITIN', 'HKID', 'IBAN', 'IP', 'MAC', 'URL', 'UUID', 'NRP',
])

function recognizerName(entity) {
  return entity.label.split(/\s+/).map((part) => {
    const upper = part.toUpperCase()
    if (recognizerAcronyms.has(upper)) return upper
    return part.charAt(0).toUpperCase() + part.slice(1)
  }).join(' ')
}

function recognizerGeography(name) {
  if (name === 'HKID') return 'Hong Kong'
  return geographyByPrefix[name.split('_')[0]] || 'Global'
}

function recognizerCategory(name, geography) {
  if (geography !== 'Global') return 'Personal information'
  if (['CREDIT_CARD', 'IBAN_CODE'].includes(name)) return 'Financial information'
  if (name === 'CRYPTO') return 'Credentials & secrets'
  if (name.startsWith('MEDICAL_')) return 'Healthcare & PHI'
  if (['IP_ADDRESS', 'MAC_ADDRESS', 'URL', 'UUID'].includes(name)) return 'Technical identifiers'
  return 'Personal information'
}

function recognizerSubcategory(category, geography) {
  if (geography !== 'Global') return 'Country-specific recognizers'
  return ({
    'Personal information': 'Global personal data', 'Financial information': 'Payment & banking',
    'Credentials & secrets': 'Cryptocurrency', 'Healthcare & PHI': 'Clinical identifiers & terms',
    'Technical identifiers': 'Network & digital identifiers',
  })[category] || 'General'
}

const aggregateDataTypes = [
  { id: 'pii', name: 'Personal information', category: 'Personal information', match_categories: ['pii', 'personal_data'], detection: 'Pipelock and Presidio', description: 'Combined personal identifiers detected through Pipelock and Presidio.' },
  { id: 'financial-data', name: 'Financial data', category: 'Financial information', match_categories: ['financial_data', 'credit_card'], detection: 'Pipelock and Presidio', description: 'Combined financial identifiers and payment information detected through Pipelock and Presidio.' },
  { id: 'credentials', name: 'Credentials and secrets', category: 'Credentials & secrets', match_categories: ['credentials', 'secrets', 'secret_or_dlp'], detection: 'Pipelock', description: 'Combined credentials, secrets, and cryptographic material detected through Pipelock.' },
  { id: 'customer-data', name: 'Customer data', category: 'Business & regulated data', match_categories: ['customer_data'], detection: 'Existing policy categories', description: 'Customer information represented by existing business policy categories.' },
  { id: 'health-data', name: 'Health information', category: 'Healthcare & PHI', match_categories: ['health_data', 'phi'], detection: 'Healthcare rule bundle and Presidio', description: 'Combined health and medical information represented by the healthcare bundle and Presidio.' },
  { id: 'source-code', name: 'Source code', category: 'Intellectual property', match_categories: ['source_code'], detection: 'Existing policy categories', description: 'Source code represented by existing intellectual-property categories.' },
  { id: 'employee-data', name: 'Employee data', category: 'Business & regulated data', match_categories: ['employee_data'], detection: 'AI Guardrail semantic categories', description: 'Employee information classified by AI Guardrail when semantic analysis is enabled.' },
  { id: 'contract-data', name: 'Contracts and legal data', category: 'Business & regulated data', match_categories: ['contract'], detection: 'AI Guardrail semantic categories', description: 'Contractual and legal content classified by AI Guardrail when semantic analysis is enabled.' },
  { id: 'corporate-confidential', name: 'Corporate confidential data', category: 'Business & regulated data', match_categories: ['corporate_confidential'], detection: 'AI Guardrail semantic categories', description: 'Corporate confidential content classified by AI Guardrail when semantic analysis is enabled.' },
  { id: 'other-sensitive', name: 'Other sensitive data', category: 'Business & regulated data', match_categories: ['other_sensitive'], detection: 'AI Guardrail semantic categories', description: 'Other sensitive content classified by AI Guardrail when semantic analysis is enabled.' },
].map((item) => ({ ...item, geography: 'Global', subcategory: item.id === 'customer-data' || item.id === 'source-code' || ['pii', 'financial-data', 'credentials', 'health-data'].includes(item.id) ? 'Combined detector groups' : 'Semantic classifications', default_mode: '' }))

const presidioDataTypes = presidioCatalog.map((entity) => {
  const geography = recognizerGeography(entity.name)
  const category = recognizerCategory(entity.name, geography)
  return {
    id: `presidio-${slug(entity.name)}`, name: recognizerName(entity), category,
    match_categories: [entity.name], detection: 'Microsoft Presidio',
    description: `Predefined Presidio recognizer for ${entity.label} (${entity.name}). Coverage depends on the configured analyzer, language, and confidence policy.`,
    geography, subcategory: recognizerSubcategory(category, geography), default_mode: entity.default_mode,
  }
})

const builtinDataTypes = [...aggregateDataTypes, ...presidioDataTypes].map((item) => ({ ...item, custom: false, source_id: '', comments: '', created_at: '', updated_at: '' }))

export function browserObjects(store) {
  return {
    internal_assets: (store.internal_assets || []).map(normalizeAsset),
    file_profiles: (store.file_profiles || []).map(normalizeFileProfile),
    data_types: [...builtinDataTypes, ...(store.custom_data_types || []).map(normalizeDataType)],
  }
}

function collectionFor(kind) {
  if (!kinds.has(kind)) throw new Error('invalid browser object kind')
  return ({ 'internal-assets': 'internal_assets', 'file-profiles': 'file_profiles', 'data-types': 'custom_data_types' })[kind]
}

function normalizeFor(kind, input) {
  if (kind === 'internal-assets') return normalizeAsset(input)
  if (kind === 'file-profiles') return normalizeFileProfile(input)
  return normalizeDataType(input)
}

export function saveBrowserObject(store, kind, input, id = '') {
  if (!input || typeof input !== 'object') throw new Error('invalid browser object')
  const collection = collectionFor(kind)
  const existingItems = store[collection] || []
  const existing = id ? existingItems.find((item) => item.id === id) : null
  if (id && (!existing || !idPattern.test(id))) return null
  const name = safeText(input.name, 128, 'object name')
  if (!name) throw new Error('object name is required')
  const items = browserObjects(store)[kind.replaceAll('-', '_')]
  if (items.some((item) => item.id !== id && item.name.toLowerCase() === name.toLowerCase())) throw new Error('object name must be unique')
  const now = new Date().toISOString()
  const normalized = normalizeFor(kind, {
    ...input, id: id || uniqueID(store, collection, name, kind === 'data-types' ? builtinDataTypes : []), name,
    created_at: existing?.created_at || now, updated_at: now,
  })
  if (!normalized.id || !idPattern.test(normalized.id)) throw new Error('invalid object identity')
  store[collection] = [...existingItems.filter((item) => item.id !== normalized.id), normalized]
  return normalized
}

export function deleteBrowserObject(store, kind, id, policies) {
  const collection = collectionFor(kind)
  const existingItems = store[collection] || []
  if (!existingItems.some((item) => item.id === id)) return false
  const reference = ({ 'internal-assets': 'internal_asset_ids', 'file-profiles': 'file_profile_id', 'data-types': 'data_type_ids' })[kind]
  const used = policies.filter((policy) => Array.isArray(policy[reference]) ? policy[reference].includes(id) : policy[reference] === id)
  if (used.length) throw new Error(`object is used by: ${used.map((policy) => policy.name).join(', ')}`)
  store[collection] = existingItems.filter((item) => item.id !== id)
  return true
}

export function expandPolicyObjects(store, policy) {
  const objects = browserObjects(store)
  const assets = objects.internal_assets.filter((asset) => policy.internal_asset_ids.includes(asset.id))
  const assetDestinations = assets.flatMap((asset) => asset.entries.flatMap((entry) => {
    if (!asset.include_subdomains || !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(entry)) return [entry]
    return [entry, `*.${entry}`]
  }))
  const expandAssetSelection = (ids) => objects.internal_assets.filter((asset) => ids.includes(asset.id)).flatMap((asset) => asset.entries.flatMap((entry) => {
    if (!asset.include_subdomains || !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(entry)) return [entry]
    return [entry, `*.${entry}`]
  }))
  const dataTypes = objects.data_types.filter((dataType) => policy.data_type_ids.includes(dataType.id))
  const profiles = objects.file_profiles.filter((profile) => policy.file_profile_id === profile.id)
  const profileExtensions = profiles.flatMap((profile) => [
    ...profile.file_extensions,
    ...(profile.unsupported_files === 'block' ? ['.unsupported'] : []),
  ])
  const profile = profiles[0]
  return {
    ...policy,
    destinations: [...new Set([...policy.destinations, ...assetDestinations])],
    entity_categories: [...new Set([...policy.entity_categories, ...dataTypes.flatMap((dataType) => dataType.match_categories)])],
    file_extensions: [...new Set([...policy.file_extensions, ...profileExtensions])],
    protected_destinations: [...new Set([...(policy.protected_destinations || []), ...expandAssetSelection(policy.protected_asset_ids || [])])],
    exclusions: [...new Set([...(policy.exclusions || []), ...expandAssetSelection(policy.excluded_asset_ids || [])])],
    file_size_limit_bytes: profile ? profile.maximum_file_size_mb * 1048576 : 0,
    upload_size_exceeded: profile?.size_exceeded_upload || '', download_size_exceeded: profile?.size_exceeded_download || '',
    upload_inspection_error: profile?.inspection_error_upload || '', download_inspection_error: profile?.inspection_error_download || '',
  }
}
