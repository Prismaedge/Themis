import test from 'node:test'
import assert from 'node:assert/strict'
import { getBrowserSensorSettings, updateBrowserSensorSettings } from './browser_sensor_settings.mjs'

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
