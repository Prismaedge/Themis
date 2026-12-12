import test from 'node:test'
import assert from 'node:assert/strict'
import { createNativeClient } from '../src/native-client.js'

test('native client times out and disconnects a stuck inspection', async () => {
  const listeners = { message: null, disconnect: null }
  const port = {
    postMessage() {},
    onMessage: { addListener: (handler) => { listeners.message = handler } },
    onDisconnect: { addListener: (handler) => { listeners.disconnect = handler } },
    disconnect() { this.disconnected = true; listeners.disconnect?.() },
  }
  globalThis.chrome = { runtime: { connectNative: () => port } }
  const client = createNativeClient()
  const response = await Promise.race([
    client.post({ type: 'start' }, 5),
    new Promise((resolve) => setTimeout(() => resolve({ status: 'test_timeout' }), 100)),
  ])
  assert.equal(response.status, 'unavailable')
  assert.equal(response.reason_code, 'inspection_timeout')
  assert.equal(port.disconnected, true)
  client.close()
})
