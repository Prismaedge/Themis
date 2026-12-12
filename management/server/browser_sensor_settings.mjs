const failureModes = new Set(['fail_open', 'fail_closed'])

export function getBrowserSensorSettings(store) {
  const settings = store.browser_sensor_settings || {}
  return {
    inspection_failure_mode: settings.inspection_failure_mode || 'fail_open',
    updated_at: settings.updated_at || '',
  }
}

export function updateBrowserSensorSettings(store, patch) {
  if (!patch || !failureModes.has(patch.inspection_failure_mode)) {
    throw new Error('inspection_failure_mode must be fail_open or fail_closed')
  }
  store.browser_sensor_settings = {
    inspection_failure_mode: patch.inspection_failure_mode,
    updated_at: new Date().toISOString(),
  }
  return getBrowserSensorSettings(store)
}
