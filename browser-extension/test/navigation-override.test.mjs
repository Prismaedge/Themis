import test from 'node:test'
import assert from 'node:assert/strict'
import { createSessionStorage } from './storage-session-fixture.mjs'

test('navigation Ask warning is forwarded to the native override exactly once', async (t) => {
  const originalChrome = globalThis.chrome
  const nativeMessages = []
  let listener
  const connection = {
    onMessageListener: undefined,
    onMessage: { addListener: (callback) => { connection.onMessageListener = callback } },
    onDisconnect: { addListener: () => {} },
    postMessage(message) {
      nativeMessages.push(message)
      queueMicrotask(() => {
        const base = { schema_version: 1, attempt_id: message.attempt_id, artifact_id: message.artifact_id, status: 'observed', reason_code: 'ok' }
        if (message.type === 'config') {
          connection.onMessageListener?.({ ...base, navigation_gate: { enabled: true, failure_mode: 'fail_closed', download_enabled: false }, secure_browsing: { password_reuse_action: 'off', protected_destinations: [], exclusions: [] } })
        } else if (message.type === 'web_policy') {
          connection.onMessageListener?.({ ...base, decision: { action: 'warn', override_allowed: true, override_reason_required: true, expires_at: new Date(Date.now() + 30000).toISOString() } })
        } else if (message.type === 'override') {
          connection.onMessageListener?.({ ...base, decision: { action: 'allow', reason_code: 'override_accepted' } })
        } else {
          connection.onMessageListener?.(base)
        }
      })
    },
    disconnect() {},
  }
  const session = createSessionStorage()
  globalThis.chrome = {
    runtime: {
      id: 'lgcmhecfokmbihbepahpgjkjgdhkddfk',
      getManifest: () => ({ version: '0.2.0' }),
      getURL: (path) => `chrome-extension://lgcmhecfokmbihbepahpgjkjgdhkddfk/${path}`,
      onMessage: { addListener: (callback) => { listener = callback } },
      onStartup: { addListener: () => {} },
      connectNative: () => connection,
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session,
    },
    declarativeNetRequest: { updateDynamicRules: async () => {}, getSessionRules: async () => [], updateSessionRules: async () => {} },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    webRequest: { onBeforeRedirect: { addListener: () => {} } },
  }
  t.after(() => { globalThis.chrome = originalChrome })

  await import(`../src/service-worker.js?navigation-override=${Date.now()}`)
  const request = (message, sender = {}) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out: ${message.type}`)), 2000)
    listener(message, sender, (response) => { clearTimeout(timer); resolve(response) })
  })
  const asked = await request({ type: 'themis.navigation.evaluate', url: 'https://ask.example/' }, { tab: { id: 7 } })
  assert.equal(asked.decision.action, 'warn')
  const allowed = await request({ type: 'themis.override', attempt_id: asked.attempt_id, artifact_id: asked.artifact_id, justification: 'Synthetic navigation approval' })

  assert.equal(allowed.decision?.action, 'allow')
  assert.equal(allowed.decision?.reason_code, 'override_accepted')
  const overrides = nativeMessages.filter((message) => message.type === 'override')
  assert.equal(overrides.length, 1)
  assert.equal(overrides[0].attempt_id, asked.attempt_id)
  assert.equal(overrides[0].artifact_id, asked.artifact_id)
  assert.equal(overrides[0].justification, 'Synthetic navigation approval')
  const permitted = await request({ type: 'themis.navigation.permit', url: 'https://ask.example/' }, { tab: { id: 7 } })
  assert.equal(permitted.status, 'observed')
  const replay = await request({ type: 'themis.navigation.permit', url: 'https://ask.example/' }, { tab: { id: 7 } })
  assert.equal(replay.reason_code, 'navigation_authorization_required')
})
