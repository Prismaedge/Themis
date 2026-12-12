const channels = new Set(['browser_upload', 'browser_prompt', 'clipboard', 'usb', 'file_access', 'desktop_app', 'print', 'http', 'mcp', 'websocket'])
const actions = new Set(['audit', 'warn', 'block', 'off'])
const activityActions = new Set(['select', 'copy', 'upload', 'write', 'print', 'open', 'connect', 'disconnect', 'submit', 'tool_call'])
const minimumAgentVersion = '0.1.18'

const defaults = [
  { id: 'browser-uploads', name: 'AI browser uploads', channel: 'browser_upload', warning_text: 'Sensitive content may be leaving the approved AI boundary.' },
  { id: 'browser-prompts', name: 'AI browser prompts', channel: 'browser_prompt', warning_text: 'Sensitive content may be submitted to an AI provider.' },
  { id: 'clipboard', name: 'Windows clipboard', channel: 'clipboard', warning_text: 'Sensitive content was copied outside an approved destination.' },
  { id: 'usb-sessions', name: 'USB device sessions', channel: 'usb', warning_text: 'Sensitive activity may involve removable media.' },
]

function safeText(value, maximum, label) {
  if (typeof value !== 'string' || value.length > maximum || /[\x00\r\n]/.test(value)) throw new Error(`invalid ${label}`)
  return value.trim()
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

function policyURL(value) {
  if (!value) return ''
  const text = safeText(value, 512, 'policy URL')
  const parsed = new URL(text)
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('invalid policy URL')
  return parsed.toString()
}

function normalizePolicy(policy) {
  return {
    id: policy.id,
    name: safeText(policy.name || policy.id, 128, 'policy name'),
    channel: policy.channel,
    enabled: policy.enabled === true,
    action: policy.action,
    activity_actions: actionList(policy.activity_actions || []),
    entity_categories: textList(policy.entity_categories || [], 'entity category'),
    endpoint_users: textList(policy.endpoint_users || [], 'endpoint user'),
    endpoint_groups: textList(policy.endpoint_groups || [], 'endpoint group'),
    providers: textList(policy.providers || [], 'provider'),
    destinations: textList(policy.destinations || [], 'destination'),
    warning_text: safeText(policy.warning_text || '', 500, 'warning text'),
    policy_url: policyURL(policy.policy_url || ''),
    override_allowed: policy.override_allowed === true,
    override_reason_required: policy.override_reason_required === true,
    minimum_agent_version: policy.minimum_agent_version || minimumAgentVersion,
    updated_at: policy.updated_at || '',
  }
}

export function channelPolicies(store) {
  const byID = new Map(defaults.map((policy) => [policy.id, normalizePolicy({
    ...policy, enabled: false, action: 'audit', activity_actions: [], entity_categories: [], endpoint_users: [], endpoint_groups: [], providers: [], destinations: [],
    policy_url: '', override_allowed: true, override_reason_required: true,
  })]))
  for (const policy of store.channel_policies || []) {
    if (policy?.id && channels.has(policy.channel) && actions.has(policy.action)) byID.set(policy.id, normalizePolicy(policy))
  }
  return [...byID.values()]
}

export function updateChannelPolicy(store, id, patch) {
  if (!patch || typeof patch !== 'object') throw new Error('invalid channel policy')
  const existing = channelPolicies(store).find((policy) => policy.id === id)
  if (!existing) return null
  const updated = { ...existing }
  if (typeof patch.enabled === 'boolean') updated.enabled = patch.enabled
  if (patch.action !== undefined) {
    if (!actions.has(patch.action)) throw new Error('action must be audit, warn, block, or off')
    updated.action = patch.action
  }
  if (patch.activity_actions !== undefined) updated.activity_actions = actionList(patch.activity_actions)
  for (const key of ['entity_categories', 'endpoint_users', 'endpoint_groups', 'providers', 'destinations']) {
    if (patch[key] !== undefined) updated[key] = textList(patch[key], key)
  }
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
  updated.updated_at = new Date().toISOString()
  const normalized = normalizePolicy(updated)
  store.channel_policies = [...(store.channel_policies || []).filter((policy) => policy.id !== id), normalized]
  return normalized
}

export function createChannelPolicy(store, input) {
  if (!input || typeof input !== 'object') throw new Error('invalid channel policy')
  const name = safeText(input.name, 128, 'policy name')
  if (!name) throw new Error('policy name is required')
  if (!channels.has(input.channel)) throw new Error('invalid channel')
  if (!actions.has(input.action)) throw new Error('action must be audit, warn, block, or off')
  const base = name.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'dlp-rule'
  const used = new Set(channelPolicies(store).map((policy) => policy.id))
  let id = base
  for (let suffix = 2; used.has(id); suffix++) id = `${base.slice(0, 52)}-${suffix}`
  const normalized = normalizePolicy({
    ...input, id, name, enabled: input.enabled === true, updated_at: new Date().toISOString(),
  })
  store.channel_policies = [...(store.channel_policies || []), normalized]
  return normalized
}

export function signedChannelPolicies(store) {
  return channelPolicies(store).map((policy) => ({
    ...policy,
    action: policy.action === 'audit' ? 'observe' : policy.action,
  }))
}
