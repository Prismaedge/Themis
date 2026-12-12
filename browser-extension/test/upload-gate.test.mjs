import test from 'node:test'
import assert from 'node:assert/strict'
import { stageFiles, restoreFiles, replayFileAction } from '../src/upload-gate.js'
import { captureWithProvider } from '../src/provider-adapters.js'

class TestDataTransfer {
  #files = []
  constructor() { this.items = { add: (file) => this.#files.push(file) } }
  get files() { return this.#files }
}
globalThis.DataTransfer = TestDataTransfer

test('upload gate prevents initial delivery and restores allowed files once', () => {
  let prevented = false
  const file = { name: 'synthetic.csv', size: 12 }
  const input = { value: 'C:\\fake\\synthetic.csv', files: [file], dispatchCount: 0 }
  input.matches = () => true
  input.dispatchEvent = () => { input.dispatchCount += 1 }
  const event = {
    target: input,
    preventDefault() { prevented = true },
    stopImmediatePropagation() {},
  }
  const files = stageFiles(event)
  assert.equal(prevented, true)
  assert.equal(input.value, '')
  assert.deepEqual(files, [file])
  assert.ok(Object.isFrozen(files))
  restoreFiles(input, files)
  assert.deepEqual(input.files, [file])
  replayFileAction(event, files)
  assert.equal(input.dispatchCount, 1)
})

function captureFixture() {
  const listeners = new Map()
  const editor = { innerText: 'synthetic prompt', closest: () => editor }
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler, capture) => listeners.set(name, { handler, capture }),
    removeEventListener: (name) => listeners.delete(name),
  }
  return { listeners, editor, root }
}

function fileEvent(input) {
  return {
    target: input,
    preventDefault() { this.defaultPrevented = true },
    stopImmediatePropagation() { this.stopped = true },
  }
}

test('capture gate blocks a confirmed upload without provider replay', async () => {
  const { listeners, root } = captureFixture()
  const reports = []
  const file = { name: 'sensitive.csv', size: 10 }
  const input = { value: 'C:\\fake\\sensitive.csv', files: [file], matches: () => true, dispatchEvent: () => { throw new Error('blocked upload replayed') } }
  captureWithProvider('gemini', root, async () => ({ status: 'observed', decision: { action: 'block', reason_code: 'sensitive_data' } }), (outcome) => reports.push(outcome))
  const change = listeners.get('change')
  assert.equal(change.capture, true)
  const event = fileEvent(input)
  await change.handler(event)
  assert.equal(event.defaultPrevented, true)
  assert.equal(input.value, '')
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'sensitive_data' }])
})

test('capture gate inspects every file before one deduplicated replay', async () => {
  const { listeners, root } = captureFixture()
  const files = [{ name: 'one.csv' }, { name: 'two.csv' }]
  const inspected = []
  let dispatchCount = 0
  const input = { value: 'C:\\fake\\one.csv', files, matches: () => true }
  const change = { handler: null }
  input.dispatchEvent = () => {
    dispatchCount += 1
    change.handler(fileEvent(input))
  }
  captureWithProvider('microsoft_copilot', root, async (event) => {
    inspected.push(event.file.name)
    return { status: 'observed', decision: { action: 'allow', reason_code: 'ok' } }
  })
  change.handler = listeners.get('change').handler
  await change.handler(fileEvent(input))
  assert.deepEqual(inspected, ['one.csv', 'two.csv'])
  assert.equal(dispatchCount, 1)
  assert.deepEqual([...input.files], files)
})

test('prompt submission is held while attachment inspection is pending', async () => {
  const { listeners, root, editor } = captureFixture()
  const reports = []
  let finish
  const inspection = new Promise((resolve) => { finish = resolve })
  const file = { name: 'pending.csv' }
  const input = { value: 'C:\\fake\\pending.csv', files: [file], matches: () => true, dispatchEvent: () => {} }
  captureWithProvider('gemini', root, () => inspection, (outcome) => reports.push(outcome))
  const changePromise = listeners.get('change').handler(fileEvent(input))
  const submit = {
    key: 'Enter', target: editor, defaultPrevented: false,
    preventDefault() { this.defaultPrevented = true },
    stopImmediatePropagation() { this.stopped = true },
  }
  listeners.get('keydown').handler(submit)
  assert.equal(submit.defaultPrevented, true)
  assert.equal(submit.stopped, true)
  assert.deepEqual(reports, [{ status: 'incomplete', reason_code: 'inspection_pending' }])
  finish({ status: 'observed', decision: { action: 'allow', reason_code: 'ok' } })
  await changePromise
})
