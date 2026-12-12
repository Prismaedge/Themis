import test from 'node:test'
import assert from 'node:assert/strict'
import { getBrowserSensorSettings, updateBrowserSensorSettings } from './browser_sensor_settings.mjs'

test('browser sensor failure mode defaults, validates, and persists', () => {
  const store = {}
  assert.equal(getBrowserSensorSettings(store).inspection_failure_mode, 'fail_open')
  const updated = updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_closed' })
  assert.equal(updated.inspection_failure_mode, 'fail_closed')
  assert.ok(updated.updated_at)
  assert.throws(() => updateBrowserSensorSettings(store, { inspection_failure_mode: 'invalid' }), /fail_open or fail_closed/)
  assert.equal(getBrowserSensorSettings(store).inspection_failure_mode, 'fail_closed')
})
