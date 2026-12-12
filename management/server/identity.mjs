import { isIP } from 'node:net'

export function normalizeEndpointUser(value) {
  if (typeof value !== 'string') return ''
  const normalized = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 160)
  return normalized.toLowerCase() === 'unassigned' ? '' : normalized
}

export function normalizeEndpointIPs(value) {
  if (!Array.isArray(value)) return []
  return [...new Set(value.filter((item) => typeof item === 'string' && isIP(item.trim())).map((item) => item.trim()))].slice(0, 32)
}

export function endpointUserMap(endpoints = []) {
  const users = new Map()
  const aliases = []
  for (const endpoint of endpoints) {
    const user = normalizeEndpointUser(endpoint?.user)
    if (!user) continue
    if (endpoint.id && !users.has(endpoint.id)) users.set(endpoint.id, user)
    for (const address of normalizeEndpointIPs(endpoint.ip_addresses)) aliases.push([address, user])
  }
  for (const [address, user] of aliases) if (!users.has(address)) users.set(address, user)
  return users
}

export function endpointIdentityMap(endpoints = []) {
  const identities = new Map()
  const ambiguous = new Set()
  const normalize = (value) => typeof value === 'string' ? value.trim().toLowerCase() : ''
  for (const endpoint of endpoints) {
    const canonical = normalize(endpoint?.alias_of) || normalize(endpoint?.id)
    if (!canonical) continue
    const aliases = [endpoint.id, endpoint.hostname, endpoint.alias_of, ...normalizeEndpointIPs(endpoint.ip_addresses)]
    for (const value of aliases) {
      const alias = normalize(value)
      if (!alias || ambiguous.has(alias)) continue
      if (identities.has(alias) && identities.get(alias) !== canonical) {
        identities.delete(alias)
        ambiguous.add(alias)
      } else {
        identities.set(alias, canonical)
      }
    }
  }
  return identities
}

export function endpointUserFor(event, endpointUsers = new Map()) {
  return normalizeEndpointUser(event?.endpoint_user) || endpointUsers.get(event?.endpoint_id) || 'Unassigned'
}
