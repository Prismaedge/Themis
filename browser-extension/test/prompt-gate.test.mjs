import test from 'node:test'
import assert from 'node:assert/strict'
import { captureWithProvider } from '../src/provider-adapters.js'

function promptFixture() {
  const listeners = new Map()
  const dispatched = []
  const editor = {
    innerText: 'summarize this customer export',
    matches: (selector) => selector.includes('contenteditable'),
    closest: () => editor,
    dispatchEvent: (event) => { dispatched.push(event) },
  }
  const root = {
    querySelector: () => editor,
    addEventListener: (name, handler, capture) => listeners.set(name, { handler, capture }),
    removeEventListener: (name) => listeners.delete(name),
  }
  const enterEvent = () => ({
    type: 'keydown', key: 'Enter', target: editor, defaultPrevented: false,
    isComposing: false, shiftKey: false, ctrlKey: false, altKey: false, metaKey: false,
    preventDefault() { this.defaultPrevented = true },
    stopImmediatePropagation() { this.stopped = true },
  })
  return { listeners, root, editor, dispatched, enterEvent }
}

const holdGate = { hold: true, fail_closed: false }
const openGate = { hold: false, fail_closed: false }

test('open gate keeps submissions fire-and-forget without holding', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  const emitted = []
  captureWithProvider('gemini', root, async (event) => { emitted.push(event.action); return { status: 'observed' } }, () => {}, { promptGate: () => openGate })
  const event = enterEvent()
  listeners.get('keydown').handler(event)
  assert.equal(event.defaultPrevented, false, 'open gate must never hold')
  assert.equal(dispatched.length, 0)
  assert.deepEqual(emitted, ['submit'])
})

test('allow decision releases the hold for a trusted manual resubmit', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  const emitted = []
  captureWithProvider('gemini', root,
    async (event) => { emitted.push(event.action); return { status: 'observed', decision: { action: 'allow', reason_code: 'ok' } } },
    () => {}, { promptGate: () => holdGate })
  const first = enterEvent()
  listeners.get('keydown').handler(first)
  assert.equal(first.defaultPrevented, true, 'held gate must prevent the original submission')
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(dispatched.length, 0, 'no synthetic replay is dispatched')
  const second = enterEvent()
  listeners.get('keydown').handler(second)
  assert.equal(second.defaultPrevented, false, 'approved resubmit is not held')
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(emitted.filter((action) => action === 'submit').length, 2, 'held inspection and the trusted resubmit are both observed')
})

test('held prompt with a block decision never reaches the provider', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  const reports = []
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', decision: { action: 'block', reason_code: 'sensitive_data' } }),
    (outcome) => reports.push(outcome), { promptGate: () => holdGate })
  listeners.get('keydown').handler(enterEvent())
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(dispatched.length, 0)
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'sensitive_data' }])
})

test('held prompt warn cancel keeps the prompt from the provider', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  const reports = []
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'p-1', artifact_id: 'pf-1', decision: { action: 'warn', reason_code: 'policy_warn', policy_id: 'browser-prompts', override_allowed: true } }),
    (outcome) => reports.push(outcome),
    { promptGate: () => holdGate, onWarn: async () => ({ proceed: false, justification: '' }) })
  listeners.get('keydown').handler(enterEvent())
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(dispatched.length, 0)
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'warn_cancelled' }])
})

test('held prompt warn allow overrides and releases a manual resubmit', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  const overrides = []
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', attempt_id: 'p-2', artifact_id: 'pf-2', decision: { action: 'warn', reason_code: 'policy_warn', policy_id: 'browser-prompts', override_allowed: true, override_reason_required: true } }),
    () => {},
    {
      promptGate: () => holdGate,
      onWarn: async () => ({ proceed: true, justification: 'ticket CS-2048' }),
      onOverride: async (message) => { overrides.push(message); return { status: 'observed', decision: { action: 'allow', reason_code: 'override_accepted' } } },
    })
  const first = enterEvent()
  listeners.get('keydown').handler(first)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(dispatched.length, 0)
  assert.deepEqual(overrides, [{ attempt_id: 'p-2', artifact_id: 'pf-2', justification: 'ticket CS-2048' }])
  const second = enterEvent()
  listeners.get('keydown').handler(second)
  assert.equal(second.defaultPrevented, false, 'override releases the resubmit without holding')
  assert.equal(dispatched.length, 0, 'no synthetic replay is needed')
})

test('held prompt follows fail-closed when the agent is unavailable', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  const reports = []
  captureWithProvider('gemini', root,
    async () => ({ status: 'unavailable', reason_code: 'agent_unavailable' }),
    (outcome) => reports.push(outcome),
    { promptGate: () => ({ hold: true, fail_closed: true }) })
  listeners.get('keydown').handler(enterEvent())
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(dispatched.length, 0)
  assert.deepEqual(reports, [{ status: 'blocked', reason_code: 'agent_unavailable' }])
})

test('held prompt fails open when the agent is unavailable under fail-open', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  captureWithProvider('gemini', root,
    async () => ({ status: 'unavailable', reason_code: 'agent_unavailable' }),
    () => {}, { promptGate: () => holdGate })
  const first = enterEvent()
  listeners.get('keydown').handler(first)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(dispatched.length, 0)
  const second = enterEvent()
  listeners.get('keydown').handler(second)
  assert.equal(second.defaultPrevented, false, 'fail-open releases the held submission for resubmit')
})

test('approval covers repeated resubmits within the window and changed text is held', async () => {
  const { listeners, root, dispatched, enterEvent } = promptFixture()
  captureWithProvider('gemini', root,
    async () => ({ status: 'observed', decision: { action: 'allow', reason_code: 'ok' } }),
    () => {}, { promptGate: () => holdGate })
  listeners.get('keydown').handler(enterEvent())
  await new Promise((resolve) => setTimeout(resolve, 0))
  const second = enterEvent()
  listeners.get('keydown').handler(second)
  assert.equal(second.defaultPrevented, false, 'approved resubmit passes')
  const third = enterEvent()
  listeners.get('keydown').handler(third)
  assert.equal(third.defaultPrevented, false, 'a lost-focus retry within the window also passes')
  const changed = enterEvent()
  changed.target = { innerText: 'different prompt', closest: () => changed.target, dispatchEvent: () => {} }
  root.querySelector = () => changed.target
  listeners.get('keydown').handler(changed)
  assert.equal(changed.defaultPrevented, true, 'different text is held for a new inspection')
  assert.equal(dispatched.length, 0, 'no synthetic replay is ever dispatched')
})
