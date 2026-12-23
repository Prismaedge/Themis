import test from 'node:test'
import assert from 'node:assert/strict'
import { getBrowserSensorSettings, navigationEnforcementForEndpoint, updateBrowserSensorSettings } from './browser_sensor_settings.mjs'

test('navigation canary projects only selected known endpoints and blocks unsafe global enablement', () => {
  const store = { endpoints: [{ id: 'NGHKPC1002' }, { id: 'WIN11-OTHER' }] }
  const selected = updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_open', navigation_enforcement_endpoint_ids: ['NGHKPC1002'] })
  assert.deepEqual(selected.navigation_enforcement_endpoint_ids, ['NGHKPC1002'])
  assert.equal(selected.navigation_enforcement_enabled, false)
  assert.equal(navigationEnforcementForEndpoint(selected, 'NGHKPC1002'), true)
  assert.equal(navigationEnforcementForEndpoint(selected, 'WIN11-OTHER'), false)
  assert.equal(navigationEnforcementForEndpoint(selected, ''), false)
  assert.throws(() => updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_open', navigation_enforcement_endpoint_ids: ['UNKNOWN'] }), /unknown endpoint/)
  assert.throws(() => updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_open', navigation_enforcement_enabled: true }), /clear the navigation canary list/)
  updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_open', navigation_enforcement_endpoint_ids: [] })
  const global = updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_open', navigation_enforcement_enabled: true })
  assert.equal(navigationEnforcementForEndpoint(global, 'WIN11-OTHER'), true)
})

test('browser sensor failure mode defaults, validates, and persists', () => {
  const store = {}
  assert.equal(getBrowserSensorSettings(store).inspection_failure_mode, 'fail_open')
  assert.equal(getBrowserSensorSettings(store).navigation_enforcement_enabled, false)
  assert.equal(getBrowserSensorSettings(store).download_enforcement_enabled, false)
  const updated = updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_closed' })
  assert.equal(updated.inspection_failure_mode, 'fail_closed')
  assert.equal(updated.navigation_enforcement_enabled, false)
  assert.equal(updated.download_enforcement_enabled, false)
  assert.ok(updated.updated_at)
  const enabled = updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_closed', navigation_enforcement_enabled: true })
  assert.equal(enabled.navigation_enforcement_enabled, true)
  assert.equal(enabled.download_enforcement_enabled, false)
  assert.throws(() => updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_closed', navigation_enforcement_enabled: 'yes' }), /must be boolean/)
  assert.throws(() => updateBrowserSensorSettings(store, { inspection_failure_mode: 'invalid' }), /fail_open or fail_closed/)
  assert.equal(getBrowserSensorSettings(store).inspection_failure_mode, 'fail_closed')
})
