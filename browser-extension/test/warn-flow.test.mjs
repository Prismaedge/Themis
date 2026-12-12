import test from 'node:test'
import assert from 'node:assert/strict'
import { captureWithProvider } from '../src/provider-adapters.js'

class TestDataTransfer {
  #files = []
  constructor() { this.items = { add: (file) => this.#files.push(file) } }
  get files() { return this.#files }
}
globalThis.DataTransfer = TestDataTransfer

function captureFixture() {
  const listeners = new Map()
  const editor = { innerText: '', closest: () => editor }
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler, capture) => listeners.set(name, { handler, capture }),
    removeEventListener: (name) => listeners.delete(name),
  }
  return { listeners, root }
}

function fileInput() {
  const input = { value: 'C:\\fake\\customer.csv', files: [{ name: 'customer.csv', size: 10 }], matches: () => true, dispatchCount: 0 }
  input.dispatchEvent = () => { input.dispatchCount += 1 }
  return input
}

function fileEvent(input) {
  return { target: input, preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() {} }
}

function warnDecision(overrides = {}) {
  return {
    action: 'warn', reason_code: 'policy_warn', policy_id: 'browser-uploads',
    warning_text: 'Sensitive content may be leaving the approved AI boundary.',
    override_allowed: true, override_reason_required: true, ...overrides,
  }
}

test('warn cancel suppresses provider replay', async () => {
  const { listeners, root } = captureFixture()
  const reports = []
  let overrideCalls = 0
  const input = fileInput()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'a-1', artifact_id: 'f-1', decision: warnDecision() }),
    (outcome) => reports.push(outcome),
    { onWarn: async () => ({ proceed: false, justification: '' }), onOverride: async () => { overrideCalls += 1; return null } })
  await listeners.get('change').handler(fileEvent(input))
  assert.equal(input.dispatchCount, 0, 'cancelled warn must not replay')
  assert.equal(overrideCalls, 0)
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'warn_cancelled' }])
})

test('warn allow with justification replays once after override', async () => {
  const { listeners, root } = captureFixture()
  const overrides = []
  const input = fileInput()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'a-2', artifact_id: 'f-2', decision: warnDecision() }),
    () => {},
    {
      onWarn: async () => ({ proceed: true, justification: 'ticket CS-1024' }),
      onOverride: async (message) => { overrides.push(message); return { status: 'observed', decision: { action: 'allow', reason_code: 'override_accepted' } } },
    })
  await listeners.get('change').handler(fileEvent(input))
  assert.equal(input.dispatchCount, 1, 'accepted override replays exactly once')
  assert.deepEqual(overrides, [{ attempt_id: 'a-2', artifact_id: 'f-2', justification: 'ticket CS-1024' }])
})

test('warn without override permission offers no continue path', async () => {
  const { listeners, root } = captureFixture()
  const reports = []
  let warnShown = 0
  const input = fileInput()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'a-3', artifact_id: 'f-3', decision: warnDecision({ override_allowed: false }) }),
    (outcome) => reports.push(outcome),
    { onWarn: async () => { warnShown += 1; return { proceed: true, justification: 'x' } } })
  await listeners.get('change').handler(fileEvent(input))
  assert.equal(input.dispatchCount, 0)
  assert.equal(warnShown, 0, 'no dialog when the policy forbids override')
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'warn_cancelled' }])
})

test('warn without a dialog handler stays blocked', async () => {
  const { listeners, root } = captureFixture()
  const reports = []
  const input = fileInput()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'a-4', artifact_id: 'f-4', decision: warnDecision() }),
    (outcome) => reports.push(outcome))
  await listeners.get('change').handler(fileEvent(input))
  assert.equal(input.dispatchCount, 0)
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'warn_cancelled' }])
})

test('rejected override stays blocked without replay', async () => {
  const { listeners, root } = captureFixture()
  const reports = []
  const input = fileInput()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'a-5', artifact_id: 'f-5', decision: warnDecision() }),
    (outcome) => reports.push(outcome),
    {
      onWarn: async () => ({ proceed: true, justification: 'ticket' }),
      onOverride: async () => ({ status: 'incomplete', reason_code: 'override_unavailable' }),
    })
  await listeners.get('change').handler(fileEvent(input))
  assert.equal(input.dispatchCount, 0)
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'override_unavailable' }])
})

test('audit decisions remain non-blocking', async () => {
  const { listeners, root } = captureFixture()
  const input = fileInput()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', decision: { action: 'observe', reason_code: 'ok' } }),
    () => {})
  await listeners.get('change').handler(fileEvent(input))
  assert.equal(input.dispatchCount, 1, 'observed uploads replay without a warn gate')
})
