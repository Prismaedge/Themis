import test from 'node:test'
import assert from 'node:assert/strict'
import { createDownloadController } from '../src/downloads.js'

function harness(action, enabled = true) {
  const calls = { pause: [], resume: [], cancel: [], tabs: [], evaluate: [] }
  let listener
  const browser = {
    runtime: { getURL: (path) => `chrome-extension://test/${path}` },
    downloads: {
      onCreated: { addListener: (handler) => { listener = handler } },
      pause: async (id) => { calls.pause.push(id) }, resume: async (id) => { calls.resume.push(id) }, cancel: async (id) => { calls.cancel.push(id) },
    },
    tabs: { create: async (options) => { calls.tabs.push(options) } },
  }
  const navigation = {
    settings: async () => ({ navigation_gate: { download_enabled: enabled, failure_mode: 'fail_open' } }),
    evaluate: async (message) => {
      calls.evaluate.push(message)
      return { status: 'observed', attempt_id: 'attempt-1', artifact_id: 'artifact-1', decision: { action, override_allowed: true, override_reason_required: false } }
    },
  }
  const item = { id: 7, state: 'in_progress', url: 'https://files.example/report.pdf', finalUrl: 'https://files.example/report.pdf', filename: 'report.pdf', fileSize: 2048, mime: 'application/pdf' }
  return { browser, navigation, calls, item, start: () => listener(item), flush: async () => { await new Promise((resolve) => setImmediate(resolve)); await new Promise((resolve) => setImmediate(resolve)); await new Promise((resolve) => setImmediate(resolve)) } }
}

test('download policy stays passive when no signed download rule is enabled', async () => {
  const context = harness('allow', false)
  const controller = createDownloadController(context.navigation, context.browser)
  void controller
  context.start()
  await context.flush()
  assert.deepEqual(context.calls.pause, [])
  assert.deepEqual(context.calls.evaluate, [])
})

test('allowed and detected downloads resume after metadata inspection', async () => {
  for (const action of ['allow', 'observe']) {
    const context = harness(action)
    createDownloadController(context.navigation, context.browser)
    context.start()
    await context.flush()
    assert.deepEqual(context.calls.pause, [7])
    assert.deepEqual(context.calls.resume, [7])
    assert.deepEqual(context.calls.cancel, [])
    assert.equal(context.calls.evaluate[0].file_extension, '.pdf')
    assert.equal(context.calls.evaluate[0].declared_size, 2048)
  }
})

test('blocked download is cancelled without opening a confirmation page', async () => {
  const context = harness('block')
  createDownloadController(context.navigation, context.browser)
  context.start()
  await context.flush()
  assert.deepEqual(context.calls.cancel, [7])
  assert.deepEqual(context.calls.tabs, [])
})

test('paused Ask download requires the matching native override before resume', async (t) => {
  const context = harness('warn')
  const controller = createDownloadController(context.navigation, context.browser)
  context.start()
  await context.flush()
  assert.deepEqual(context.calls.pause, [7])
  assert.match(context.calls.tabs[0].url, /navigation-gate\.html\?download=7$/)
  assert.equal(context.calls.tabs[0].url.includes('files.example'), false)
  const record = await controller.pending({ download_id: 7 })
  assert.equal(record.url, 'https://files.example/report.pdf')
  assert.equal((await controller.resume({ download_id: 7 })).reason_code, 'download_authorization_required')
  controller.authorizeOverride({ attempt_id: 'attempt-1' }, { decision: { action: 'allow' } })
  assert.equal((await controller.resume({ download_id: 7 })).status, 'observed')
  assert.deepEqual(context.calls.resume, [7])

  const cancelled = harness('warn')
  const cancelling = createDownloadController(cancelled.navigation, cancelled.browser)
  cancelled.start()
  await cancelled.flush()
  await cancelling.cancel({ download_id: 7 })
  assert.deepEqual(cancelled.calls.cancel, [7])
  t.mock.restoreAll()
})

test('expired pending download cannot be resumed', async (t) => {
  const now = 100000
  t.mock.method(Date, 'now', () => now)
  const context = harness('warn')
  const controller = createDownloadController(context.navigation, context.browser)
  context.start()
  await context.flush()
  t.mock.method(Date, 'now', () => now + 31000)
  assert.equal(await controller.pending({ download_id: 7 }), null)
  assert.equal((await controller.resume({ download_id: 7 })).reason_code, 'download_authorization_required')
})
