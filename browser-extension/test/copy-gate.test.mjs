import test from 'node:test'
import assert from 'node:assert/strict'
import { captureWithProvider } from '../src/provider-adapters.js'
import { emitCaptureEvent } from '../src/capture-events.js'

const flush = () => new Promise((resolve) => setImmediate(resolve))

function copyFixture(response, options = {}) {
  const listeners = new Map()
  const emitted = []
  const writes = []
  const reports = []
  const root = {
    defaultView: { navigator: { clipboard: { writeText: async (text) => writes.push(text) } } },
    getSelection: () => ({ toString: () => 'synthetic copied text' }),
    addEventListener: (name, handler, capture) => listeners.set(name, { handler, capture }),
    removeEventListener: (name) => listeners.delete(name),
  }
  captureWithProvider('gmail', root, async (event) => { emitted.push(event); return response }, (event) => reports.push(event), {
    promptGate: () => ({ hold: true, fail_closed: true }), ...options,
  })
  const event = {
    defaultPrevented: false,
    preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() {},
  }
  return { listeners, emitted, writes, reports, event }
}

test('held Copy block prevents the clipboard write', async () => {
  const fixture = copyFixture({ status: 'observed', decision: { action: 'block', reason_code: 'sensitive_data' } })
  const { handler, capture } = fixture.listeners.get('copy')
  assert.equal(capture, true)
  handler(fixture.event)
  await flush()
  assert.equal(fixture.event.defaultPrevented, true)
  assert.equal(fixture.writes.length, 0)
  assert.equal(fixture.emitted[0].action, 'copy')
  assert.equal(fixture.reports.at(-1).status, 'blocked')
})

test('held Copy allow writes exactly once', async () => {
  const fixture = copyFixture({ status: 'observed' })
  fixture.listeners.get('copy').handler(fixture.event)
  await flush()
  assert.deepEqual(fixture.writes, ['synthetic copied text'])
  assert.equal(fixture.reports.at(-1).reason_code, 'copy_applied')
})

test('held Copy warn cancel prevents the clipboard write', async () => {
  const fixture = copyFixture({ status: 'observed', attempt_id: 'copy-attempt', artifact_id: 'copy-artifact', decision: { action: 'warn', override_allowed: true } }, {
    onWarn: async () => ({ proceed: false }),
  })
  fixture.listeners.get('copy').handler(fixture.event)
  await flush()
  assert.equal(fixture.writes.length, 0)
  assert.equal(fixture.reports.at(-1).reason_code, 'warn_cancelled')
})

test('Copy capture enters the native prompt inspection path', async (t) => {
  const messages = []
  globalThis.chrome = { runtime: { sendMessage: async (message) => { messages.push(message); return { status: 'observed', reason_code: 'ok' } } } }
  t.after(() => { delete globalThis.chrome })
  await emitCaptureEvent({ action: 'copy', provider: 'gmail', text: 'synthetic copied text' }, () => {})
  assert.deepEqual(messages.map((message) => ({ type: message.type, action: message.action, provider: message.provider })), [{ type: 'themis.prompt', action: 'copy', provider: 'gmail' }])
})
