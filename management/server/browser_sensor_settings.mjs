const failureModes = new Set(['fail_open', 'fail_closed'])
const endpointPattern = /^[A-Za-z0-9_.-]{1,128}$/

function normalizeEndpointIDs(value) {
  if (!Array.isArray(value)) throw new Error('navigation_enforcement_endpoint_ids must be an array')
  const result = []
  for (const id of value) {
    if (typeof id !== 'string' || !endpointPattern.test(id)) throw new Error('invalid navigation canary endpoint ID')
    if (!result.includes(id)) result.push(id)
  }
  if (result.length > 64) throw new Error('navigation canary supports at most 64 endpoints')
  return result
}

function storedEndpointIDs(value) {
  if (!Array.isArray(value)) return []
  return [...new Set(value.filter((id) => typeof id === 'string' && endpointPattern.test(id)))].slice(0, 64)
}

export function getBrowserSensorSettings(store) {
  const settings = store.browser_sensor_settings || {}
  return {
    inspection_failure_mode: settings.inspection_failure_mode || 'fail_open',
    navigation_enforcement_enabled: settings.navigation_enforcement_enabled === true,
    navigation_enforcement_endpoint_ids: storedEndpointIDs(settings.navigation_enforcement_endpoint_ids),
    download_enforcement_enabled: settings.download_enforcement_enabled === true,
    updated_at: settings.updated_at || '',
  }
}

export function navigationEnforcementForEndpoint(settings, endpointID = '') {
  if (settings.navigation_enforcement_enabled === true) return true
  return Boolean(endpointID && (settings.navigation_enforcement_endpoint_ids || []).includes(endpointID))
}

export function updateBrowserSensorSettings(store, patch) {
  if (!patch || !failureModes.has(patch.inspection_failure_mode)) {
    throw new Error('inspection_failure_mode must be fail_open or fail_closed')
  }
  for (const key of ['navigation_enforcement_enabled', 'download_enforcement_enabled']) {
    if (patch[key] !== undefined && typeof patch[key] !== 'boolean') throw new Error(`${key} must be boolean`)
  }
  const current = getBrowserSensorSettings(store)
  const candidate = { ...current, ...patch }
  candidate.navigation_enforcement_endpoint_ids = patch.navigation_enforcement_endpoint_ids === undefined
    ? current.navigation_enforcement_endpoint_ids
    : normalizeEndpointIDs(patch.navigation_enforcement_endpoint_ids)
  const known = new Set([
    ...(store.endpoints || []).map((endpoint) => endpoint.id || endpoint.endpoint_id),
    ...(store.sic_endpoints || []).map((endpoint) => endpoint.endpoint_id),
  ].filter(Boolean))
  for (const id of candidate.navigation_enforcement_endpoint_ids) {
    if (!known.has(id)) throw new Error(`unknown endpoint in navigation canary: ${id}`)
  }
  if (candidate.navigation_enforcement_enabled && candidate.navigation_enforcement_endpoint_ids.length) {
    throw new Error('clear the navigation canary list before enabling global navigation enforcement')
  }
  store.browser_sensor_settings = { ...candidate, updated_at: new Date().toISOString() }
  return getBrowserSensorSettings(store)
}
