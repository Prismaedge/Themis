import test from 'node:test'
import assert from 'node:assert/strict'
import { createResponseObserver, normalizeResponseText } from '../src/response-observer.js'

function fixture(provider = 'gemini') {
  const element = { innerText: '', closest: () => null }
  const root = {
    location: { origin: `https://${provider === 'gemini' ? 'gemini.google.com' : 'copilot.microsoft.com'}`, pathname: '/app/synthetic' },
    body: {},
    querySelectorAll: () => [element],
    querySelector: () => null,
  }
  let callback
  let enabled = true
  const observer = {
    observe: (target, options) => { observer.target = target; observer.options = options },
    disconnect: () => { observer.disconnected = true },
  }
  const turns = []
  const controller = createResponseObserver(provider, root, (turn) => { turns.push(turn) }, {
    idleMs: 15, isEnabled: () => enabled, observerFactory: (callbackValue) => { callback = callbackValue; return observer }, now: () => 1700000000000,
  })
  return { element, root, turns, callback: () => callback(), controller, setEnabled: (value) => { enabled = value }, observer }
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

test('response observer waits for stable completion and deduplicates turns', async () => {
  const { element, turns, callback, controller } = fixture()
  element.innerText = 'Synthetic response first fragment'
  callback()
  await delay(5)
  assert.equal(turns.length, 0, 'streaming fragment was emitted too early')
  element.innerText = 'Synthetic response first fragment and completion'
  callback()
  await delay(30)
  assert.equal(turns.length, 1)
  assert.equal(turns[0].complete, true)
  assert.equal(turns[0].text, 'Synthetic response first fragment and completion')
  assert.match(turns[0].conversation_id, /^[a-f0-9]{64}$/)
  callback()
  await delay(30)
  assert.equal(turns.length, 1, 'unchanged response was emitted twice')
  element.innerText = 'A distinct synthetic provider response'
  callback()
  await delay(30)
  assert.equal(turns.length, 2)
  assert.notEqual(turns[0].turn_id, turns[1].turn_id)
  controller.close()
})

test('response observer waits for generation and enablement', async () => {
  const { element, root, turns, callback, controller, setEnabled } = fixture('microsoft_copilot')
  setEnabled(false)
  element.innerText = 'Response captured only after enablement'
  callback()
  await delay(30)
  assert.equal(turns.length, 0)
  setEnabled(true)
  root.querySelector = () => ({})
  callback()
  await delay(30)
  assert.equal(turns.length, 0, 'response was emitted while generation was active')
  root.querySelector = () => null
  callback()
  await delay(30)
  assert.equal(turns.length, 1)
  controller.close()
})

test('response normalization removes control characters and excessive whitespace', () => {
  assert.equal(normalizeResponseText('  First line\r\nSecond line\n\n\n\nThird line\u0000  '), 'First line\nSecond line\n\nThird line')
})
