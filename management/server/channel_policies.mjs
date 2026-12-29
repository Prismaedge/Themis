import { createHash } from 'node:crypto'
import { expandPolicyObjects } from './browser_objects.mjs'
import { expandIdentityPolicyObjects } from './identity_access.mjs'

const channels = new Set(['browser_upload', 'browser_prompt', 'browser_download', 'browser_extension', 'password_reuse', 'phishing_protection', 'clipboard', 'usb', 'file_access', 'desktop_app', 'print', 'http', 'mcp', 'websocket', 'web_access'])
const actions = new Set(['audit', 'warn', 'block', 'prevent', 'off'])
const activityActions = new Set(['select', 'copy', 'paste', 'upload', 'download', 'write', 'print', 'open', 'connect', 'disconnect', 'submit', 'tool_call'])
const minimumAgentVersion = '0.1.18'
const ruleTypes = new Set(['genai', 'browse', 'access', 'browsing', 'extensions'])
const eventTypes = new Set(['file_upload', 'file_download', 'prompt', 'paste', 'copy', 'access', 'password_reuse', 'phishing_event', 'clipboard', 'usb', 'file_access', 'desktop_app', 'print', 'http', 'mcp', 'websocket', 'extension'])
const scopedEventDefinitions = {
  prompt: { channel: 'browser_prompt', activity: 'submit' },
  paste: { channel: 'browser_prompt', activity: 'paste' },
  copy: { channel: 'browser_prompt', activity: 'copy' },
  file_upload: { channel: 'browser_upload', activity: 'upload' },
  file_download: { channel: 'browser_download', activity: 'download' },
  access: { channel: 'web_access', activity: 'connect' },
  password_reuse: { channel: 'password_reuse', activity: 'submit' },
  phishing_event: { channel: 'phishing_protection', activity: 'connect' },
}

const defaults = [
  { id: 'browser-uploads', name: 'AI browser uploads', channel: 'browser_upload', warning_text: 'Sensitive content may be leaving the approved AI boundary.' },
  { id: 'browser-prompts', name: 'AI browser prompts', channel: 'browser_prompt', warning_text: 'Sensitive content may be submitted to an AI provider.' },
  {
    id: 'hkid-bulk-ask', name: 'HKID bulk submission confirmation', channel: 'browser_prompt', enabled: true, action: 'warn',
    activity_actions: ['submit'], entity_categories: [], data_type_ids: ['presidio-hkid'], providers: ['gemini', 'microsoft_copilot'], minimum_match_count: 4,
    minimum_agent_version: '0.1.24', override_allowed: true, override_reason_required: false,
    warning_text: 'Four or more valid Hong Kong identity card numbers were detected. Confirm before submitting this content.',
    comments: 'Ask for user confirmation when a GenAI prompt contains more than three checksum-valid HKIDs.',
  },
  { id: 'browser-downloads', name: 'Browser file downloads', channel: 'browser_download', minimum_agent_version: '0.1.22', warning_text: 'This file type is restricted by the signed download policy.' },
  { id: 'web-access', name: 'Web destination access', channel: 'web_access', minimum_agent_version: '0.1.22', warning_text: 'This destination is restricted by the signed web access policy.' },
  { id: 'password-reuse', name: 'Corporate password reuse', channel: 'password_reuse', minimum_agent_version: '0.1.22', warning_text: 'A corporate password field was submitted to a non-approved destination.' },
  { id: 'phishing-protection', name: 'Verified phishing protection', channel: 'phishing_protection', minimum_agent_version: '0.1.22', warning_text: 'A verified phishing or malicious-site verdict matched this destination.' },
  { id: 'clipboard', name: 'Windows clipboard', channel: 'clipboard', warning_text: 'Sensitive content was copied outside an approved destination.' },
  { id: 'usb-sessions', name: 'USB device sessions', channel: 'usb', warning_text: 'Sensitive activity may involve removable media.' },
]

function safeText(value, maximum, label) {
  if (typeof value !== 'string' || value.length > maximum || /[\x00\r\n]/.test(value)) throw new Error(`invalid ${label}`)
  return value.trim()
}

function minimumMatchCount(value) {
  if (value === undefined) return 1
  if (!Number.isInteger(value) || value < 1 || value > 1000) throw new Error('minimum_match_count must be an integer from 1 to 1000')
  return value
}

function textList(value, label) {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`)
  return value.map((item) => safeText(item, 128, label)).filter(Boolean).slice(0, 64)
}

function actionList(value) {
  const actionsValue = textList(value, 'activity action')
  for (const action of actionsValue) {
    if (!activityActions.has(action)) throw new Error('invalid activity action')
  }
  return actionsValue
}

function idList(value, label) {
  const values = textList(value, label)
  for (const item of values) if (!/^[a-z0-9-]+$/.test(item)) throw new Error(`invalid ${label}`)
  return values
}

function defaultRuleType(channel) {
  if (['browser_upload', 'browser_prompt'].includes(channel)) return 'genai'
  if (channel === 'browser_download') return 'browse'
  if (channel === 'browser_extension') return 'extensions'
  return channel === 'web_access' ? 'access' : 'browsing'
}

function validRuleType(value) {
  const ruleType = safeText(value, 16, 'rule type')
  if (!ruleTypes.has(ruleType)) throw new Error('invalid rule type')
  return ruleType
}

function validEventType(value) {
  const eventType = safeText(value, 32, 'event type')
  if (!eventTypes.has(eventType)) throw new Error('invalid event type')
  return eventType
}

function defaultEventType(channel) {
  return ({ browser_upload: 'file_upload', browser_prompt: 'prompt', browser_download: 'file_download', browser_extension: 'extension', web_access: 'access', password_reuse: 'password_reuse', phishing_protection: 'phishing_event' })[channel] || channel
}

function policyEventTypes(policy, fallback) {
  if (policy.event_types === undefined) return [fallback]
  const selected = [...new Set(textList(policy.event_types, 'event type').map(validEventType))]
  if (!selected.length) throw new Error('at least one event type is required')
  if (selected.length > 1) {
    for (const eventType of selected) {
      if (!scopedEventDefinitions[eventType]) throw new Error(`event type cannot be combined: ${eventType}`)
    }
  }
  return selected
}

function withSignedPolicyIDs(policy) {
  const selected = policy.event_types || [policy.event_type]
  return {
    ...policy,
    signed_policy_ids: selected.map((eventType, index) => {
      if (index === 0) return policy.id
      const digest = createHash('sha256').update(`${policy.id}:${eventType}`).digest('hex').slice(0, 16)
      return `scope-${digest}`
    }),
  }
}

function extensionList(value) {
  const extensions = textList(value, 'file extension').map((item) => item.toLowerCase())
  for (const extension of extensions) {
    if (!/^\.[a-z0-9][a-z0-9+_-]{0,15}$/.test(extension)) throw new Error('invalid file extension')
  }
  return extensions
}

function extensionIDList(value) {
  const values = textList(value, 'extension ID')
  for (const item of values) if (!/^(\*|[a-p]{32})$/.test(item)) throw new Error('invalid extension ID')
  return values
}

function extensionStoreList(value) {
  const values = textList(value, 'extension store')
  for (const item of values) if (!['local', 'chrome_web_store', 'edge_add_ons'].includes(item)) throw new Error('invalid extension store')
  return values
}

function extensionPermissionList(value) {
  const values = textList(value, 'extension permission')
  for (const item of values) if (!['nativeMessaging', 'storage'].includes(item)) throw new Error('invalid extension permission')
  return values
}

function policyURL(value) {  if (!value) return ''
  const text = safeText(value, 512, 'policy URL')
  const parsed = new URL(text)
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('invalid policy URL')
  return parsed.toString()
}

function normalizePolicy(policy) {
  if (!['none', 'enable', 'disable'].includes(policy.incognito_mode || 'none')) throw new Error('invalid incognito mode')
  for (const key of ['safe_search', 'search_reputation']) {
    if (policy[key] !== undefined && policy[key] !== null && typeof policy[key] !== 'boolean') throw new Error(`${key} must be boolean`)
  }
  const eventType = validEventType(policy.event_type || defaultEventType(policy.channel))
  const selectedEventTypes = policyEventTypes(policy, eventType)
  const primary = policy.event_types === undefined ? null : scopedEventDefinitions[selectedEventTypes[0]]
  const channel = primary?.channel || policy.channel
  if (policy.action === 'prevent' && !['browser_upload', 'browser_prompt', 'browser_download'].includes(channel)) throw new Error('prevent requires a DLP channel')
  if (!Number.isInteger(policy.file_size_limit_bytes || 0) || (policy.file_size_limit_bytes || 0) < 0 || (policy.file_size_limit_bytes || 0) > 1099511627776) throw new Error('invalid file size limit')
  for (const key of ['upload_size_exceeded', 'download_size_exceeded', 'upload_inspection_error', 'download_inspection_error']) {
    if (!['', 'allow', 'block'].includes(policy[key] || '')) throw new Error(`invalid ${key}`)
  }
  for (const key of ['access_upload_action', 'access_download_action']) {
    if (!['', 'allow', 'audit', 'block'].includes(policy[key] || '')) throw new Error(`invalid ${key}`)
    if (channel !== 'web_access' && policy[key]) throw new Error(`${key} requires Access Control`)
  }
  const secure = ['password_reuse', 'phishing_protection'].includes(channel)
  if (!secure && (policy.safe_search != null || policy.search_reputation != null || !['', 'none'].includes(policy.incognito_mode || '') || (policy.protected_destinations || []).length || (policy.exclusions || []).length || (policy.protected_asset_ids || []).length || (policy.excluded_asset_ids || []).length)) throw new Error('secure browsing settings require a secure browsing channel')
  return {
    id: policy.id,
    priority: policy.priority || 0,
    name: safeText(policy.name || policy.id, 128, 'policy name'),
    channel,
    rule_type: validRuleType(policy.rule_type || defaultRuleType(channel)),
    event_type: primary ? selectedEventTypes[0] : eventType,
    event_types: selectedEventTypes,
    enabled: policy.enabled === true,
    action: policy.action,
    activity_actions: primary ? [primary.activity] : actionList(policy.activity_actions || []),
    entity_categories: textList(policy.entity_categories || [], 'entity category'),
    minimum_match_count: minimumMatchCount(policy.minimum_match_count),
    endpoint_users: textList(policy.endpoint_users || [], 'endpoint user'),
    endpoint_groups: textList(policy.endpoint_groups || [], 'endpoint group'),
    endpoint_group_ids: idList(policy.endpoint_group_ids || [], 'endpoint group ID'),
    managed_application_ids: idList(policy.managed_application_ids || [], 'managed application ID'),
    extension_ids: extensionIDList(policy.extension_ids || []),
    extension_stores: extensionStoreList(policy.extension_stores || []),
    extension_permissions: extensionPermissionList(policy.extension_permissions || []),
    providers: textList(policy.providers || [], 'provider'),
    destinations: textList(policy.destinations || [], 'destination'),
    file_extensions: extensionList(policy.file_extensions || []),
    risk_categories: textList(policy.risk_categories || [], 'risk category').map((item) => item.toLowerCase()),
    internal_asset_ids: idList(policy.internal_asset_ids || [], 'internal asset ID'),
    data_type_ids: idList(policy.data_type_ids || [], 'data type ID'),
    file_profile_id: safeText(policy.file_profile_id || '', 64, 'file profile ID'),
    file_size_limit_bytes: policy.file_size_limit_bytes || 0,
    upload_size_exceeded: policy.upload_size_exceeded || '', download_size_exceeded: policy.download_size_exceeded || '',
    upload_inspection_error: policy.upload_inspection_error || '', download_inspection_error: policy.download_inspection_error || '',
    access_upload_action: policy.access_upload_action || '', access_download_action: policy.access_download_action || '',
    comments: safeText(policy.comments || '', 500, 'policy comments'),
    warning_text: safeText(policy.warning_text || '', 500, 'warning text'),
    policy_url: policyURL(policy.policy_url || ''),
    override_allowed: policy.override_allowed === true,
    override_reason_required: policy.override_reason_required === true,
    minimum_agent_version: policy.minimum_agent_version || minimumAgentVersion,
    logging_enabled: policy.logging_enabled !== false,
    protected_destinations: textList(policy.protected_destinations || [], 'protected destination'),
    exclusions: textList(policy.exclusions || [], 'exclusion'),
    protected_asset_ids: idList(policy.protected_asset_ids || [], 'protected asset ID'),
    excluded_asset_ids: idList(policy.excluded_asset_ids || [], 'excluded asset ID'),
    safe_search: typeof policy.safe_search === 'boolean' ? policy.safe_search : null,
    search_reputation: typeof policy.search_reputation === 'boolean' ? policy.search_reputation : null,
    incognito_mode: policy.incognito_mode || 'none',
    updated_at: policy.updated_at || '',
  }
}

function normalizeStoredPolicy(policy) {
  const normalized = normalizePolicy(policy)
  if (normalized.id === 'hkid-bulk-ask' && normalized.entity_categories.includes('HKID')) {
    normalized.data_type_ids = [...new Set([...normalized.data_type_ids, 'presidio-hkid'])]
    normalized.entity_categories = normalized.entity_categories.filter((category) => category !== 'HKID')
  }
  return normalized
}

function legacySpecificity(policy) {
  let score = 0
  for (const key of ['activity_actions', 'entity_categories', 'endpoint_users', 'endpoint_groups', 'providers', 'destinations', 'file_extensions', 'risk_categories', 'extension_ids', 'extension_stores', 'extension_permissions']) score += policy[key].length
  for (const destination of policy.destinations) {
    if (!/[?*\[\]{}]/.test(destination)) score += 1
    if (destination.includes('/')) score += 1
  }
  return score
}

function actionPrecedence(action) {
  return ({ block: 4, prevent: 4, warn: 3, audit: 2, observe: 2, off: 1 })[action] || 0
}

function orderedIDs(store, policies) {
  const valid = new Set(policies.map((policy) => policy.id))
  const declared = Array.isArray(store.channel_policy_order) ? store.channel_policy_order.filter((id) => valid.has(id)) : []
  const seen = new Set(declared)
  return [...declared, ...policies.map((policy) => policy.id).filter((id) => !seen.has(id))]
}

function clonePolicy(store, existing, name, id) {
  const copy = normalizePolicy({ ...existing, id, name, priority: 0, updated_at: new Date().toISOString() })
  store.channel_policies = [...(store.channel_policies || []).filter((policy) => policy.id !== id), copy]
  return copy
}

function pinOrder(store) {
  const order = channelPolicies(store).map((policy) => policy.id)
  store.channel_policy_order = order
  return order
}

export function channelPolicies(store) {
  const byID = new Map(defaults.map((policy) => [policy.id, normalizePolicy({
    activity_actions: [], entity_categories: [], endpoint_users: [], endpoint_groups: [], providers: [], destinations: [],
    ...policy,
    enabled: policy.enabled === true, action: policy.action || 'audit',
    policy_url: policy.policy_url || '', override_allowed: policy.override_allowed ?? true, override_reason_required: policy.override_reason_required ?? true,
  })]))
  for (const policy of store.channel_policies || []) {
    if (policy?.id && channels.has(policy.channel) && actions.has(policy.action)) byID.set(policy.id, normalizeStoredPolicy(policy))
  }
  let policies = [...byID.values()]
  if (!Array.isArray(store.channel_policy_order) || store.channel_policy_order.length === 0) {
    // Legacy migration: reproduce the former specificity/action result once.
    // The first mutation pins this order for deterministic first-match rollout.
    policies = policies.slice().sort((left, right) => legacySpecificity(right) - legacySpecificity(left) || actionPrecedence(right.action) - actionPrecedence(left.action))
  }
  const byId = new Map(policies.map((policy) => [policy.id, policy]))
  return orderedIDs(store, policies).map((id, index) => withSignedPolicyIDs({ ...byId.get(id), priority: index + 1 }))
}

export function updateChannelPolicy(store, id, patch) {
  if (!patch || typeof patch !== 'object') throw new Error('invalid channel policy')
  const existing = channelPolicies(store).find((policy) => policy.id === id)
  if (!existing) return null
  pinOrder(store)
  const updated = { ...existing }
  if (patch.name !== undefined) {
    const name = safeText(patch.name, 128, 'policy name')
    if (!name) throw new Error('policy name is required')
    updated.name = name
  }
  if (patch.channel !== undefined) {
    const channel = safeText(patch.channel, 32, 'channel')
    if (!channels.has(channel)) throw new Error('invalid channel')
    updated.channel = channel
  }
  if (patch.rule_type !== undefined) updated.rule_type = safeText(patch.rule_type, 16, 'rule type')
  if (patch.event_type !== undefined) {
    updated.event_type = safeText(patch.event_type, 32, 'event type')
    if (patch.event_types === undefined) updated.event_types = [updated.event_type]
  }
  if (patch.event_types !== undefined) updated.event_types = textList(patch.event_types, 'event type').map(validEventType)
  if (typeof patch.enabled === 'boolean') updated.enabled = patch.enabled
  if (patch.action !== undefined) {
    if (!actions.has(patch.action)) throw new Error('action must be audit, warn, block, prevent, or off')
    updated.action = patch.action
  }
  if (patch.activity_actions !== undefined) updated.activity_actions = actionList(patch.activity_actions)
  if (patch.minimum_match_count !== undefined) updated.minimum_match_count = patch.minimum_match_count
  if (patch.minimum_agent_version !== undefined) {
    const version = safeText(patch.minimum_agent_version, 16, 'minimum agent version')
    if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('invalid minimum agent version')
    updated.minimum_agent_version = version
  }
  for (const key of ['entity_categories', 'endpoint_users', 'endpoint_groups', 'endpoint_group_ids', 'managed_application_ids', 'providers', 'destinations', 'protected_destinations', 'exclusions', 'protected_asset_ids', 'excluded_asset_ids']) {
    if (patch[key] !== undefined) updated[key] = textList(patch[key], key)
  }
  if (patch.file_extensions !== undefined) updated.file_extensions = extensionList(patch.file_extensions)
  if (patch.risk_categories !== undefined) updated.risk_categories = textList(patch.risk_categories, 'risk category').map((item) => item.toLowerCase())
  if (patch.internal_asset_ids !== undefined) updated.internal_asset_ids = idList(patch.internal_asset_ids, 'internal asset ID')
  if (patch.data_type_ids !== undefined) updated.data_type_ids = idList(patch.data_type_ids, 'data type ID')
  if (patch.extension_ids !== undefined) updated.extension_ids = extensionIDList(patch.extension_ids)
  if (patch.extension_stores !== undefined) updated.extension_stores = extensionStoreList(patch.extension_stores)
  if (patch.extension_permissions !== undefined) updated.extension_permissions = extensionPermissionList(patch.extension_permissions)
  if (patch.file_profile_id !== undefined) updated.file_profile_id = safeText(patch.file_profile_id, 64, 'file profile ID')
  for (const key of ['access_upload_action', 'access_download_action']) {
    if (patch[key] !== undefined) updated[key] = patch[key]
  }
  if (patch.comments !== undefined) updated.comments = safeText(patch.comments, 500, 'policy comments')
  if (patch.warning_text !== undefined) updated.warning_text = safeText(patch.warning_text, 500, 'warning text')
  if (patch.policy_url !== undefined) updated.policy_url = policyURL(patch.policy_url)
  if (patch.override_allowed !== undefined) {
    if (typeof patch.override_allowed !== 'boolean') throw new Error('override_allowed must be boolean')
    updated.override_allowed = patch.override_allowed
  }
  if (patch.override_reason_required !== undefined) {
    if (typeof patch.override_reason_required !== 'boolean') throw new Error('override_reason_required must be boolean')
    updated.override_reason_required = patch.override_reason_required
  }
  if (patch.logging_enabled !== undefined) {
    if (typeof patch.logging_enabled !== 'boolean') throw new Error('logging_enabled must be boolean')
    updated.logging_enabled = patch.logging_enabled
  }
  for (const key of ['safe_search', 'search_reputation']) {
    if (patch[key] !== undefined) {
      if (patch[key] !== null && typeof patch[key] !== 'boolean') throw new Error(`${key} must be boolean`)
      updated[key] = patch[key]
    }
  }
  if (patch.incognito_mode !== undefined) updated.incognito_mode = patch.incognito_mode
  updated.updated_at = new Date().toISOString()
  const normalized = normalizePolicy(updated)
  store.channel_policies = [...(store.channel_policies || []).filter((policy) => policy.id !== id), normalized]
  return channelPolicies(store).find((policy) => policy.id === id)
}

export function createChannelPolicy(store, input) {
  if (!input || typeof input !== 'object') throw new Error('invalid channel policy')
  const name = safeText(input.name, 128, 'policy name')
  if (!name) throw new Error('policy name is required')
  if (!channels.has(input.channel)) throw new Error('invalid channel')
  if (!actions.has(input.action)) throw new Error('action must be audit, warn, block, prevent, or off')
  const priorOrder = pinOrder(store)
  const base = name.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'dlp-rule'
  const used = new Set(channelPolicies(store).map((policy) => policy.id))
  let id = base
  for (let suffix = 2; used.has(id); suffix++) id = `${base.slice(0, 52)}-${suffix}`
  const normalized = normalizePolicy({
    ...input, id, name, enabled: input.enabled === true, updated_at: new Date().toISOString(),
  })
  store.channel_policies = [...(store.channel_policies || []), normalized]
  store.channel_policy_order = [...priorOrder, id]
  return channelPolicies(store).find((policy) => policy.id === id)
}

export function cloneChannelPolicy(store, id, position = 'below') {
  if (!['above', 'below'].includes(position)) throw new Error('clone position must be above or below')
  const order = pinOrder(store)
  const existing = channelPolicies(store).find((policy) => policy.id === id)
  if (!existing) return null
  const used = new Set(order)
  let cloneID = `${id}-copy`
  for (let suffix = 2; used.has(cloneID); suffix++) cloneID = `${id}-copy-${suffix}`
  clonePolicy(store, existing, `${existing.name} Copy`, cloneID)
  const at = order.indexOf(id)
  order.splice(at + (position === 'below' ? 1 : 0), 0, cloneID)
  store.channel_policy_order = order
  return channelPolicies(store).find((policy) => policy.id === cloneID)
}

export function moveChannelPolicy(store, id, direction, targetID = '') {
  if (!['up', 'down'].includes(direction)) throw new Error('move direction must be up or down')
  const order = pinOrder(store)
  const at = order.indexOf(id)
  if (at < 0) return null
  if (targetID) {
    if (!order.includes(targetID) || targetID === id) throw new Error('invalid move target')
    const [moving] = order.splice(at, 1)
    const targetAt = order.indexOf(targetID)
    order.splice(targetAt + (direction === 'down' ? 1 : 0), 0, moving)
  } else {
    const target = direction === 'up' ? at - 1 : at + 1
    if (target < 0 || target >= order.length) return channelPolicies(store)
    const previous = order[at]
    order[at] = order[target]
    order[target] = previous
  }
  store.channel_policy_order = order
  return channelPolicies(store)
}

export function deleteChannelPolicy(store, id) {
  if (defaults.some((policy) => policy.id === id)) return false
  const before = store.channel_policies || []
  if (!before.some((policy) => policy.id === id)) return false
  pinOrder(store)
  store.channel_policies = before.filter((policy) => policy.id !== id)
  store.channel_policy_order = store.channel_policy_order.filter((policyID) => policyID !== id)
  return true
}

export function signedChannelPolicies(store) {
  const expanded = channelPolicies(store).flatMap((policy) => {
    const selected = policy.event_types || [policy.event_type]
    const multiple = selected.length > 1
    return selected.map((eventType, index) => {
      const definition = multiple ? scopedEventDefinitions[eventType] : null
      if (multiple && !definition) throw new Error(`event type cannot be combined: ${eventType}`)
      const fileScoped = ['file_upload', 'file_download'].includes(eventType)
      const scopedAction = eventType === 'file_upload' && policy.access_upload_action ? policy.access_upload_action : eventType === 'file_download' && policy.access_download_action ? policy.access_download_action : policy.action
      return {
        ...policy,
        id: policy.signed_policy_ids[index],
        channel: definition?.channel || policy.channel,
        event_type: eventType,
        event_types: undefined,
        activity_actions: definition ? [definition.activity] : policy.activity_actions,
        file_extensions: multiple && !fileScoped ? [] : policy.file_extensions,
        file_profile_id: multiple && !fileScoped ? '' : policy.file_profile_id,
        signed_policy_ids: undefined,
        action: scopedAction === 'audit' ? 'observe' : scopedAction,
        access_upload_action: undefined, access_download_action: undefined,
      }
    })
  }).map((policy) => expandIdentityPolicyObjects(store, expandPolicyObjects(store, policy)))
  const seen = new Set()
  return expanded.map((policy, index) => {
    if (seen.has(policy.id)) throw new Error(`duplicate signed policy identity: ${policy.id}`)
    seen.add(policy.id)
    return { ...policy, priority: index + 1 }
  })
}
