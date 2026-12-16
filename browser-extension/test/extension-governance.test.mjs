import test from 'node:test'
import assert from 'node:assert/strict'
import { captureWithProvider } from '../src/provider-adapters.js'

const extensionID = 'lgcmhecfokmbihbepahpgjkjgdhkddfk'

test('disabled provider sensor leaves prompt paste and file activity untouched', async () => {
  const listeners = new Map()
  const emitted = []
  const editor = { innerText: 'ordinary provider prompt', matches: () => true, closest: () => editor }
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler) => listeners.set(name, handler),
    removeEventListener: (name) => listeners.delete(name),
  }
  captureWithProvider('gemini', root, (event) => emitted.push(event), () => {}, { promptGate: () => ({ hold: true, fail_closed: true, disabled: true }) })
  const prompt = { key: 'Enter', target: editor, defaultPrevented: false, preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() {} }
  listeners.get('keydown')(prompt)
  assert.equal(prompt.defaultPrevented, false)
  listeners.get('paste')({ clipboardData: { getData: () => 'ordinary pasted text' } })
  const file = { target: { files: [{ name: 'ordinary.txt' }], matches: () => true }, defaultPrevented: false, preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() {} }
  await listeners.get('change')(file)
  assert.equal(file.defaultPrevented, false)
  assert.deepEqual(emitted, [])
})

test('native config disables content submission and Allow restores normal inspection', async (t) => {
  const originalChrome = globalThis.chrome
  const originalNow = Date.now
  const nativeMessages = []
  let listener
  let disabled = true
  const respond = (connection, message) => queueMicrotask(() => connection.onMessageListener?.({
    schema_version: 1, attempt_id: message.attempt_id, artifact_id: message.artifact_id,
    status: 'observed', reason_code: disabled && message.type !== 'config' ? 'inspection_disabled' : 'ok', prompt_gate: { hold: false, fail_closed: false, disabled },
  }))
  globalThis.chrome = {
    runtime: {
      id: extensionID,
      getManifest: () => ({ version: '0.1.1' }),
      onMessage: { addListener: (callback) => { listener = callback } },
      onStartup: { addListener: () => {} },
      connectNative: () => {
        const connection = {
          onMessageListener: undefined,
          onMessage: { addListener: (callback) => { connection.onMessageListener = callback } },
          onDisconnect: { addListener: () => {} },
          postMessage: (message) => { nativeMessages.push(message); respond(connection, message) },
          disconnect: () => {},
        }
        return connection
      },
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
    },
  }
  t.after(() => { globalThis.chrome = originalChrome; Date.now = originalNow })
  await import(`../src/service-worker.js?governance=${Date.now()}`)
  assert.equal(typeof listener, 'function')
  const request = (message) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out: ${message.type}`)), 2000)
    listener(message, {}, (response) => { clearTimeout(timer); resolve(response) })
  })
  const gate = await request({ type: 'themis.prompt.gate', provider: 'gemini' })
  assert.deepEqual(gate, { hold: false, fail_closed: false, disabled: true, semantic_analysis: { enabled: false, content_mode: 'redacted', max_text_bytes: 262144 } })
  assert.equal(nativeMessages.length, 1)
  assert.equal(nativeMessages[0].type, 'config')
  assert.equal(nativeMessages[0].extension_id, extensionID)
  const prompt = await request({ type: 'themis.prompt', provider: 'gemini', action: 'submit', text: 'ordinary prompt that must not be inspected' })
  assert.equal(prompt.reason_code, 'inspection_disabled')
  const file = await request({ type: 'themis.file.start', provider: 'gemini', action: 'file_select', mediaType: 'text/plain', size: 12, fileExtension: '.txt' })
  assert.equal(file.reason_code, 'inspection_disabled')
  assert.equal(nativeMessages.length, 1, 'disabled prompt and file operations must not create native attempts')

  disabled = false
  Date.now = () => originalNow() + 31000
  const allowedGate = await request({ type: 'themis.prompt.gate', provider: 'gemini' })
  assert.equal(allowedGate.disabled, false)
  Date.now = originalNow
  const allowed = await request({ type: 'themis.prompt', provider: 'gemini', action: 'submit', text: 'inspection restored' })
  assert.equal(allowed.status, 'observed')
  assert.notEqual(allowed.reason_code, 'inspection_disabled')
  assert.deepEqual(nativeMessages.map((message) => message.type), ['config', 'config', 'start', 'chunk', 'complete'])
  assert.equal(nativeMessages.every((message) => message.extension_id === extensionID), true)
  assert.ok(nativeMessages.some((message) => message.type === 'chunk' && message.content_base64))

  disabled = true
  const stale = await request({ type: 'themis.prompt', provider: 'gemini', action: 'submit', text: 'policy changed before the cached gate expired' })
  assert.equal(stale.reason_code, 'inspection_disabled')
  assert.deepEqual(nativeMessages.slice(-1).map((message) => message.type), ['start'], 'a native Disable response must stop subsequent chunks immediately')
})
