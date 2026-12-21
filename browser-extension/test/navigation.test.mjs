import test from 'node:test'
import assert from 'node:assert/strict'
import { createNavigationController, normalizeNavigationURL } from '../src/navigation.js'

function harness(decision, failureMode = 'fail_open', secureBrowsing = null) {
  const updates = { dynamic: [], session: [] }
  const messages = []
  let navigationListener
  let redirectListener
  let redirectFilter
  const browser = {
    runtime: { id: 'lgcmhecfokmbihbepahpgjkjgdhkddfk', getManifest: () => ({ version: '0.2.0' }), getURL: (path) => `chrome-extension://lgcmhecfokmbihbepahpgjkjgdhkddfk/${path}` },
    storage: { local: { get: async () => ({}), set: async () => {} } },
    declarativeNetRequest: {
      updateDynamicRules: async (update) => { updates.dynamic.push(update) },
      updateSessionRules: async (update) => { updates.session.push(update) },
    },
    webNavigation: { onBeforeNavigate: { addListener: (listener) => { navigationListener = listener } } },
    webRequest: { onBeforeRedirect: { addListener: (listener, filter) => { redirectListener = listener; redirectFilter = filter } } },
  }
  const native = { post: async (message) => {
    messages.push(message)
    return message.type === 'config'
      ? { status: 'observed', navigation_gate: { enabled: true, failure_mode: failureMode }, ...(secureBrowsing ? { secure_browsing: secureBrowsing } : {}) }
      : decision ? { status: 'observed', attempt_id: message.attempt_id, artifact_id: message.artifact_id, decision: typeof decision === 'function' ? decision(message) : decision }
        : { status: 'unavailable', reason_code: 'agent_unavailable' }
  } }
  return { browser, native, updates, messages, listener: () => navigationListener, redirectFilter: () => redirectFilter, redirect: (details) => redirectListener(details) }
}

test('navigation accepts only bounded HTTP(S) destinations without credentials', () => {
  assert.equal(normalizeNavigationURL('https://example.com/path#private'), 'https://example.com/path')
  for (const value of ['javascript:alert(1)', 'file:///C:/secret.txt', 'https://user:password@example.com/', '']) assert.throws(() => normalizeNavigationURL(value))
})

test('active navigation policy installs a main-frame pre-delivery gate', async () => {
  const context = harness({ action: 'allow' })
  const controller = createNavigationController(context.native, context.browser)
  const configured = await controller.configure()
  assert.equal(configured.enabled, true)
  assert.equal(configured.failure_mode, 'fail_open')
  const rule = context.updates.dynamic.at(-1).addRules[0]
  assert.equal(rule.condition.resourceTypes[0], 'main_frame')
  assert.equal(rule.action.type, 'redirect')
  assert.equal(rule.action.redirect.extensionPath, '/navigation-gate.html')
  assert.equal(rule.action.redirect.regexSubstitution, undefined)
})

test('block never authorizes a destination or installs an exception', async () => {
  const context = harness({ action: 'block', override_allowed: false })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const response = await controller.evaluate({ url: 'https://blocked.example/' }, { tab: { id: 7 } })
  assert.equal(response.decision.action, 'block')
  assert.equal((await controller.permit({ url: 'https://blocked.example/' }, { tab: { id: 7 } })).reason_code, 'navigation_authorization_required')
  assert.equal(context.updates.session.length, 0)
})

test('allow exception is exact-URL, tab-bound, and consumed on navigation', async () => {
  const context = harness({ action: 'allow' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  await controller.evaluate({ url: 'https://allowed.example/path?q=1' }, { tab: { id: 9 } })
  assert.equal((await controller.permit({ url: 'https://allowed.example/other' }, { tab: { id: 9 } })).reason_code, 'navigation_authorization_required')
  const permitted = await controller.permit({ url: 'https://allowed.example/path?q=1' }, { tab: { id: 9 } })
  assert.equal(permitted.status, 'observed')
  const rule = context.updates.session.at(-1).addRules[0]
  assert.deepEqual(rule.condition.tabIds, [9])
  assert.equal(rule.action.type, 'allow')
  assert.equal((await controller.permit({ url: 'https://allowed.example/path?q=1' }, { tab: { id: 9 } })).reason_code, 'navigation_authorization_required')
})

test('Ask Continue is bound to the native attempt and consumed once', async () => {
  const context = harness({ action: 'warn', override_allowed: true })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const response = await controller.evaluate({ url: 'https://ask.example/' }, { tab: { id: 4 } })
  assert.equal((await controller.permit({ url: 'https://ask.example/' }, { tab: { id: 4 } })).status, 'incomplete')
  controller.authorizeOverride({ attempt_id: response.attempt_id }, { decision: { action: 'allow' } })
  assert.equal((await controller.permit({ url: 'https://ask.example/' }, { tab: { id: 4 } })).status, 'observed')
})

test('agent outage follows cached fail-closed and fail-open policy', async () => {
  for (const [mode, action] of [['fail_closed', 'block'], ['fail_open', 'allow']]) {
    const context = harness(null, mode)
    const controller = createNavigationController(context.native, context.browser)
    await controller.configure()
    const response = await controller.evaluate({ url: 'https://unknown.example/' }, { tab: { id: 2 } })
    assert.equal(response.decision.action, action)
    assert.equal(response.decision.reason_code, mode === 'fail_closed' ? 'reputation_unavailable' : 'agent_unavailable_fail_open')
  }
})


test('Safe Search installs explicit query controls for supported search engines', async () => {
  const context = harness({ action: 'allow' }, 'fail_open', { password_reuse_action: 'off', protected_destinations: [], exclusions: [], safe_search: true, search_reputation: true, incognito_mode: 'none' })
  const controller = createNavigationController(context.native, context.browser)
  const configured = await controller.configure()
  assert.equal(configured.secure_browsing.safe_search, true)
  const rules = context.updates.dynamic.at(-1).addRules.filter((rule) => rule.action.redirect.transform)
  assert.equal(rules.length, 3)
  assert.deepEqual(rules.map((rule) => rule.action.redirect.transform.queryTransform.addOrReplaceParams[0].key), ['safe', 'adlt', 'kp'])
})

test('password reuse native message carries verified metadata and no password fields', async () => {
  const context = harness({ action: 'block' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const response = await controller.evaluate({ url: 'https://personal.example/login', capability: 'password_reuse', reuse_verified: true }, { tab: { id: 8 } })
  assert.equal(response.decision.action, 'block')
  const message = context.messages.at(-1)
  assert.equal(message.action, 'submit')
  assert.equal(message.reuse_verified, true)
  assert.equal(Object.keys(message).some((key) => /password|text|content/i.test(key) && key !== 'password_reuse'), false)
})


test('redirect context recovers original URL without placing it in the gate address', async () => {
  const context = harness({ action: 'allow' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  assert.deepEqual(context.redirectFilter(), { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] })
  context.redirect({ frameId: 0, tabId: 11, url: 'http://allowed.example/path', redirectUrl: context.browser.runtime.getURL('navigation-gate.html') })
  assert.deepEqual(controller.current({}, { tab: { id: 11 } }), { status: 'observed', url: 'http://allowed.example/path' })
  assert.equal(controller.current({}, { tab: { id: 12 } }).status, 'incomplete')
  await controller.evaluate({ url: 'http://allowed.example/path' }, { tab: { id: 11 } })
  await controller.permit({ url: 'http://allowed.example/path' }, { tab: { id: 11 } })
  assert.equal(controller.current({}, { tab: { id: 11 } }).status, 'incomplete')
})
