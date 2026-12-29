import test from 'node:test'
import assert from 'node:assert/strict'
import { captureWithProvider, providerForOrigin, normalizeAction } from '../src/provider-adapters.js'

test('provider allowlist and explicit actions', () => {
  assert.equal(providerForOrigin('https://gemini.google.com/app'), 'gemini')
  assert.equal(providerForOrigin('https://copilot.microsoft.com/'), 'microsoft_copilot')
  assert.equal(providerForOrigin('https://copilot.com/'), 'microsoft_copilot')
  assert.equal(providerForOrigin('https://copilot.cloud.microsoft/'), 'microsoft_copilot')
  assert.equal(providerForOrigin('https://example.com/'), '')
  assert.equal(normalizeAction('paste'), 'paste')
  assert.throws(() => normalizeAction('keydown'))
})

test('Copilot Enter submission emits the current editor text', () => {
  const listeners = new Map()
  const editor = { innerText: 'synthetic prompt', matches: (selector) => selector.includes('contenteditable') }
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler) => listeners.set(name, handler),
    removeEventListener: (name) => listeners.delete(name),
  }
  const emitted = []
  captureWithProvider('microsoft_copilot', root, (event) => emitted.push(event))
  const keydown = listeners.get('keydown')
  assert.equal(typeof keydown, 'function', 'Enter submissions need a keydown listener')
  keydown({ key: 'Enter', shiftKey: true, target: editor })
  assert.equal(emitted.length, 0, 'Shift+Enter must keep its newline behavior')
  keydown({ key: 'Enter', target: editor })
  listeners.get('click')({ target: { closest: () => ({}) } })
  assert.deepEqual(emitted, [{ action: 'submit', provider: 'microsoft_copilot', text: 'synthetic prompt' }], 'an immediate click echo must not duplicate Enter evidence')
})

test('Copilot Enter is observed before the provider prevents default', () => {
  const editor = { innerText: 'synthetic prompt', matches: (selector) => selector.includes('contenteditable'), closest: () => editor }
  const keydownListeners = []
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler, options) => {
      if (name === 'keydown') keydownListeners.push({ handler, capture: options === true })
    },
    removeEventListener: () => {},
  }
  const emitted = []
  captureWithProvider('microsoft_copilot', root, (event) => emitted.push(event))
  const event = { key: 'Enter', target: editor, defaultPrevented: false, isComposing: false, shiftKey: false, ctrlKey: false, altKey: false, metaKey: false }
  for (const listener of keydownListeners.filter((item) => item.capture)) listener.handler(event)
  event.defaultPrevented = true
  for (const listener of keydownListeners.filter((item) => !item.capture)) listener.handler(event)
  assert.deepEqual(emitted, [{ action: 'submit', provider: 'microsoft_copilot', text: 'synthetic prompt' }])
})


test('expanded application catalog maps web, social, and cloud hosts with explicit capture coverage', () => {
  const expected = new Map([
    ['https://mail.google.com/', 'gmail'],
    ['https://outlook.office.com/', 'outlook'],
    ['https://outlook.cloud.microsoft/', 'outlook'],
    ['https://www.facebook.com/', 'facebook'],
    ['https://onedrive.live.com/', 'onedrive'],
    ['https://drive.google.com/', 'google_drive'],
  ])
  for (const [origin, provider] of expected) assert.equal(providerForOrigin(origin), provider)
  const registrations = []
  const root = {
    querySelector: () => null,
    addEventListener: (name) => registrations.push(name),
    removeEventListener: () => {},
  }
  captureWithProvider('google_drive', root, () => {})
  assert.deepEqual(registrations.sort(), ['change', 'drop'])
  const emailRegistrations = []
  const emailRoot = {
    querySelector: () => null,
    addEventListener: (name) => emailRegistrations.push(name),
    removeEventListener: () => {},
  }
  captureWithProvider('gmail', emailRoot, () => {})
  assert.ok(emailRegistrations.includes('paste'))
  assert.ok(emailRegistrations.includes('copy'))
  assert.ok(emailRegistrations.includes('keydown'))
  assert.ok(emailRegistrations.includes('click'))
})
