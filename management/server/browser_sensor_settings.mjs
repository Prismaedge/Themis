const failureModes = new Set(['fail_open', 'fail_closed'])

export function getBrowserSensorSettings(store) {
  const settings = store.browser_sensor_settings || {}
  return {
    inspection_failure_mode: settings.inspection_failure_mode || 'fail_open',
    navigation_enforcement_enabled: settings.navigation_enforcement_enabled === true,
    download_enforcement_enabled: settings.download_enforcement_enabled === true,
    updated_at: settings.updated_at || '',
  }
}

export function updateBrowserSensorSettings(store, patch) {
  if (!patch || !failureModes.has(patch.inspection_failure_mode)) {
    throw new Error('inspection_failure_mode must be fail_open or fail_closed')
  }
  for (const key of ['navigation_enforcement_enabled', 'download_enforcement_enabled']) {
    if (patch[key] !== undefined && typeof patch[key] !== 'boolean') throw new Error(`${key} must be boolean`)
  }
  store.browser_sensor_settings = {
    ...getBrowserSensorSettings(store),
    ...patch,
    updated_at: new Date().toISOString(),
  }
  return getBrowserSensorSettings(store)
}
