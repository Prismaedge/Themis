import test from 'node:test'
import assert from 'node:assert/strict'
import { captureWithProvider } from '../src/provider-adapters.js'
import { insertPastedText } from '../src/paste-gate.js'
import { emitCaptureEvent } from '../src/capture-events.js'

const flush = () => new Promise((resolve) => setImmediate(resolve))

function pasteFixture(response) {
  const listeners = new Map()
  const emitted = []
  const reports = []
  const editor = {
    value: 'beforeafter', selectionStart: 6, selectionEnd: 6,
    closest: () => editor, focus() {}, setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end }, dispatchEvent() {},
  }
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler) => listeners.set(name, handler),
    removeEventListener: (name) => listeners.delete(name),
  }
  captureWithProvider('gemini', root, async (event) => { emitted.push(event); return response }, (event) => reports.push(event), { promptGate: () => ({ hold: true, fail_closed: true }) })
  const event = {
    target: editor, defaultPrevented: false,
    clipboardData: { getData: () => 'synthetic paste' },
    preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() {},
  }
  return { listeners, emitted, reports, editor, event }
}

test('held Paste block prevents provider insertion and preserves the original editor value', async () => {
  const fixture = pasteFixture({ status: 'observed', decision: { action: 'block', reason_code: 'sensitive_data' } })
  fixture.listeners.get('paste')(fixture.event)
  await flush()
  assert.equal(fixture.event.defaultPrevented, true)
  assert.equal(fixture.editor.value, 'beforeafter')
  assert.deepEqual(fixture.emitted.map((event) => event.action), ['paste'])
  assert.equal(fixture.reports.at(-1).status, 'blocked')
})

test('held Paste allow restores the text once at the original cursor', async () => {
  const fixture = pasteFixture({ status: 'observed' })
  fixture.listeners.get('paste')(fixture.event)
  await flush()
  assert.equal(fixture.event.defaultPrevented, true)
  assert.equal(fixture.editor.value, 'beforesynthetic pasteafter')
  assert.equal(fixture.editor.selectionStart, 21)
  assert.equal(fixture.reports.at(-1).reason_code, 'paste_applied')
})

test('contenteditable Paste replay restores a cloned selection and emits input', () => {
  let inserted
  const inputEvents = []
  const range = {
    deleteContents() {}, insertNode(node) { inserted = node }, setStartAfter(node) { inserted = node }, collapse() {},
  }
  const selection = { removeAllRanges() {}, addRange() {} }
  const editor = {
    ownerDocument: { defaultView: { getSelection: () => selection }, createTextNode: (text) => ({ text }) },
    focus() {}, dispatchEvent: (event) => inputEvents.push(event),
  }
  assert.equal(insertPastedText(editor, range, 'synthetic paste'), true)
  assert.equal(inserted.text, 'synthetic paste')
  assert.equal(inputEvents.length, 1)
  assert.equal(inputEvents[0].type, 'input')
})

test('Paste capture enters the existing native prompt inspection path', async (t) => {
  const messages = []
  globalThis.chrome = { runtime: { sendMessage: async (message) => { messages.push(message); return { status: 'observed', reason_code: 'ok' } } } }
  t.after(() => { delete globalThis.chrome })
  const response = await emitCaptureEvent({ action: 'paste', provider: 'gemini', text: 'synthetic paste' }, () => {})
  assert.equal(response.status, 'observed')
  assert.deepEqual(messages.map((message) => ({ type: message.type, action: message.action })), [{ type: 'themis.prompt', action: 'paste' }])
})


test('Paste hold registers in capture phase before provider target handlers', () => {
  const registrations = []
  const removals = []
  const root = {
    querySelector: () => null,
    addEventListener: (name, handler, capture) => registrations.push({ name, handler, capture }),
    removeEventListener: (name, handler, capture) => removals.push({ name, handler, capture }),
  }
  const cleanup = captureWithProvider('gemini', root, () => {})
  const registration = registrations.find((item) => item.name === 'paste')
  assert.equal(registration.capture, true)
  cleanup()
  const removal = removals.find((item) => item.name === 'paste')
  assert.equal(removal.capture, true)
  assert.equal(removal.handler, registration.handler)
})
