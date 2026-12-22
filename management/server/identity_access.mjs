import { ensureConnectionProfiles } from './connection_profiles.mjs'

const idPattern = /^[a-z0-9-]+$/
const kinds = new Set(['users', 'groups', 'managed-applications'])

function safeText(value, maximum, label) {
  if (typeof value !== 'string' || value.length > maximum || /[\x00\r\n]/.test(value)) throw new Error(`invalid ${label}`)
  return value.trim()
}

function textList(value, label, maximum = 128) {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`)
  return [...new Set(value.map((item) => safeText(item, maximum, label)).filter(Boolean).slice(0, 64))]
}

function idList(value, label) {
  const values = textList(value, label)
  for (const item of values) if (!idPattern.test(item)) throw new Error(`invalid ${label}`)
  return values
}

function slug(value) {
  return value.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'object'
}

function uniqueID(store, collection, name) {
  const base = slug(name)
  const used = new Set((store[collection] || []).map((item) => item.id))
  let id = base
  for (let suffix = 2; used.has(id); suffix++) id = `${base.slice(0, 52)}-${suffix}`
  return id
}

function validURL(value, label) {
  const text = safeText(value, 2048, label)
  const parsed = new URL(text)
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error(`invalid ${label}`)
  return parsed.toString()
}

function normalizeUser(input) {
  const subject = safeText(input.subject, 128, 'user subject')
  if (!subject) throw new Error('user subject is required')
  const email = safeText(input.email || '', 254, 'email')
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('invalid email')
  return {
    id: input.id, name: safeText(input.name, 128, 'user name'), subject,
    email, phone: safeText(input.phone || '', 64, 'phone'), enabled: input.enabled !== false,
    comments: safeText(input.comments || '', 500, 'user comments'),
    created_at: input.created_at || '', updated_at: input.updated_at || '',
  }
}

function normalizeGroup(input) {
  return {
    id: input.id, name: safeText(input.name, 128, 'group name'),
    description: safeText(input.description || '', 500, 'group description'), member_ids: idList(input.member_ids || [], 'member ID'),
    comments: safeText(input.comments || '', 500, 'group comments'),
    created_at: input.created_at || '', updated_at: input.updated_at || '',
  }
}

function normalizeApplication(input) {
  if (!['configured', 'custom'].includes(input.type)) throw new Error('invalid managed application type')
  const applicationKind = input.application_kind || 'genai'
  if (!['genai', 'web', 'cloud', 'social'].includes(applicationKind)) throw new Error('invalid managed application kind')
  if (!Array.isArray(input.related_urls || []) || (input.type === 'custom' && (input.related_urls || []).length > 5)) throw new Error('related URL limit is 5')
  return {
    id: input.id, name: safeText(input.name, 128, 'application name'), type: input.type, application_kind: applicationKind,
    organization_identifiers: textList(input.organization_identifiers || [], 'organization identifier'),
    main_url: validURL(input.main_url, 'main URL'), related_urls: (input.related_urls || []).map((url) => validURL(url, 'related URL')),
    comments: safeText(input.comments || '', 500, 'application comments'),
    created_at: input.created_at || '', updated_at: input.updated_at || '',
  }
}

function configuredApplications(store) {
  const configs = store.managed_application_configs || {}
  return ensureConnectionProfiles(store).map((profile) => normalizeApplication({
    id: profile.id, name: profile.provider, type: 'configured', application_kind: profile.application_kind || 'genai',
    organization_identifiers: Array.isArray(configs[profile.id]) ? configs[profile.id] : [],
    main_url: profile.inspection_urls[0] || `https://${profile.inspection_domains[0] || profile.provider.toLowerCase()}`,
    related_urls: profile.inspection_domains.slice(1).map((domain) => `https://${domain}`), comments: '', created_at: '', updated_at: '',
  }))
}

export function identityAccess(store) {
  return {
    users: (store.identity_users || []).map(normalizeUser),
    groups: (store.identity_groups || []).map(normalizeGroup),
    managed_applications: [...configuredApplications(store), ...(store.custom_applications || []).map(normalizeApplication)],
  }
}

function collectionFor(kind) {
  if (!kinds.has(kind)) throw new Error('invalid identity object kind')
  return ({ users: 'identity_users', groups: 'identity_groups', 'managed-applications': 'custom_applications' })[kind]
}

export function saveIdentityObject(store, kind, input, id = '') {
  if (!input || typeof input !== 'object') throw new Error('invalid identity object')
  const collection = collectionFor(kind)
  const existingItems = store[collection] || []
  const existing = id ? existingItems.find((item) => item.id === id) : null
  if (id && (!existing || !idPattern.test(id))) return null
  const now = new Date().toISOString()
  let normalized
  if (kind === 'users') {
    const name = safeText(input.name, 128, 'user name')
    const subject = safeText(input.subject, 128, 'user subject')
    if (!name) throw new Error('user name is required')
    if ((store.identity_users || []).some((item) => item.id !== id && item.name.toLowerCase() === name.toLowerCase())) throw new Error('user name must be unique')
    if ((store.identity_users || []).some((item) => item.id !== id && item.subject.toLowerCase() === subject.toLowerCase())) throw new Error('user subject must be unique')
    normalized = normalizeUser({ ...input, id: id || uniqueID(store, collection, subject), name, subject, created_at: existing?.created_at || now, updated_at: now })
  } else if (kind === 'groups') {
    const name = safeText(input.name, 128, 'group name')
    if (!name) throw new Error('group name is required')
    if ((store.identity_groups || []).some((item) => item.id !== id && item.name.toLowerCase() === name.toLowerCase())) throw new Error('group name must be unique')
    const memberIDs = idList(input.member_ids || [], 'member ID')
    const members = identityAccess(store).users.filter((user) => memberIDs.includes(user.id))
    if (members.length !== memberIDs.length) throw new Error('group contains an unknown user')
    normalized = normalizeGroup({ ...input, id: id || uniqueID(store, collection, name), name, member_ids: memberIDs, created_at: existing?.created_at || now, updated_at: now })
  } else {
    if (input.type !== 'custom') throw new Error('custom application type is required')
    const name = safeText(input.name, 128, 'application name')
    if (!name) throw new Error('application name is required')
    const applications = identityAccess(store).managed_applications
    if (applications.some((item) => item.id !== id && item.name.toLowerCase() === name.toLowerCase())) throw new Error('application name must be unique')
    if (applications.filter((item) => item.type === 'custom').length >= 10 && !existing) throw new Error('custom application limit reached')
    normalized = normalizeApplication({ ...input, id: id || uniqueID(store, collection, name), name, created_at: existing?.created_at || now, updated_at: now })
  }
  if (!normalized.id || !idPattern.test(normalized.id)) throw new Error('invalid identity object identity')
  store[collection] = [...existingItems.filter((item) => item.id !== normalized.id), normalized]
  return normalized
}

export function saveManagedApplicationConfig(store, id, identifiers) {
  if (!idPattern.test(id)) throw new Error('invalid application ID')
  if (!ensureConnectionProfiles(store).some((profile) => profile.id === id)) return null
  store.managed_application_configs = { ...(store.managed_application_configs || {}), [id]: textList(identifiers, 'organization identifier') }
  return configuredApplications(store).find((application) => application.id === id)
}

export function deleteIdentityObject(store, kind, id, policies) {
  const collection = collectionFor(kind)
  const existingItems = store[collection] || []
  if (!existingItems.some((item) => item.id === id)) return false
  if (kind === 'users' && (store.identity_groups || []).some((group) => group.member_ids.includes(id))) throw new Error('user is a member of a group')
  const reference = kind === 'groups' ? 'endpoint_group_ids' : 'managed_application_ids'
  if (kind !== 'users') {
    const used = policies.filter((policy) => (policy[reference] || []).includes(id))
    if (used.length) throw new Error(`object is used by: ${used.map((policy) => policy.name).join(', ')}`)
  }
  store[collection] = existingItems.filter((item) => item.id !== id)
  return true
}

export function expandIdentityPolicyObjects(store, policy) {
  const objects = identityAccess(store)
  const usersByID = new Map(objects.users.map((user) => [user.id, user]))
  const groupMembers = objects.groups.filter((group) => policy.endpoint_group_ids.includes(group.id)).flatMap((group) => group.member_ids.map((id) => usersByID.get(id)).filter((user) => user?.enabled).map((user) => user.subject))
  const applicationURLs = objects.managed_applications.filter((application) => policy.managed_application_ids.includes(application.id)).flatMap((application) => [application.main_url, ...application.related_urls])
  const applicationHosts = applicationURLs.map((entry) => new URL(entry).hostname)
  return {
    ...policy,
    endpoint_users: [...new Set([...policy.endpoint_users, ...groupMembers])],
    destinations: [...new Set([...policy.destinations, ...applicationURLs, ...applicationHosts])],
  }
}
