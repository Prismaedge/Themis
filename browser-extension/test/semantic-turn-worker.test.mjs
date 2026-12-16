import test from 'node:test'
import assert from 'node:assert/strict'

const extensionID = 'lgcmhecfokmbihbepahpgjkjgdhkddfk'

test('semantic worker correlates prompt and response without plaintext extension storage', async (t) => {
  const originalChrome = globalThis.chrome
  const nativeMessages = []
  const storageWrites = []
  let listener
  globalThis.chrome = {
    runtime: {
      id: extensionID,
      getManifest: () => ({ version: '0.1.2' }),
      onMessage: { addListener: (callback) => { listener = callback } },
      onStartup: { addListener: () => {} },
      connectNative: () => {
        const connection = {
          onMessageListener: undefined,
          onMessage: { addListener: (callback) => { connection.onMessageListener = callback } },
          onDisconnect: { addListener: () => {} },
          postMessage: (message) => {
            nativeMessages.push(message)
            queueMicrotask(() => connection.onMessageListener?.({
              schema_version: 1, attempt_id: message.attempt_id, artifact_id: message.artifact_id,
              status: 'observed', reason_code: message.type === 'semantic_turn' ? 'semantic_queued' : 'ok', analysis_id: message.attempt_id,
              prompt_gate: { hold: false, fail_closed: false, disabled: false, semantic_analysis: { enabled: true, content_mode: 'redacted', max_text_bytes: 262144 } },
            }))
          },
          disconnect: () => {},
        }
        return connection
      },
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: {
        get: async () => ({}),
        set: async (value) => { storageWrites.push(value) },
        remove: async () => {},
      },
    },
  }
  t.after(() => { globalThis.chrome = originalChrome })
  await import(`../src/service-worker.js?semantic=${Date.now()}`)
  const request = (message) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out: ${message.type}`)), 2000)
    listener(message, {}, (response) => { clearTimeout(timer); resolve(response) })
  })
  await request({ type: 'themis.prompt', provider: 'gemini', action: 'submit', text: 'Synthetic prompt for semantic correlation' })
  const result = await request({ type: 'themis.semantic.turn', provider: 'gemini', conversation_id: 'conversation-test', turn_id: 'turn-test', complete: true, collected_at: '2026-12-17T00:00:00.000Z', text: 'Synthetic provider response for semantic analysis' })
  assert.equal(result.reason_code, 'semantic_queued')
  const semantic = nativeMessages.find((message) => message.type === 'semantic_turn')
  assert.ok(semantic)
  assert.equal(semantic.semantic_turn.content.outbound_text, 'Synthetic prompt for semantic correlation')
  assert.equal(semantic.semantic_turn.content.inbound_text, 'Synthetic provider response for semantic analysis')
  assert.equal(semantic.semantic_turn.content.mode, 'redacted')
  assert.equal(semantic.semantic_turn.content.redaction.scan_completed, false)
  assert.equal(semantic.semantic_turn.content.redaction.status, 'not_applied')
  assert.match(semantic.semantic_turn.content.text_sha256, /^[a-f0-9]{64}$/)
  assert.equal(semantic.declared_size, semantic.semantic_turn.content.text.length)
  assert.doesNotMatch(JSON.stringify(storageWrites), /Synthetic prompt for semantic correlation|Synthetic provider response for semantic analysis/)
})
