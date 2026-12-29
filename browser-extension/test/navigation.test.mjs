import test from 'node:test'
import assert from 'node:assert/strict'
import { createNavigationController, normalizeNavigationURL } from '../src/navigation.js'
import { createSessionStorage } from './storage-session-fixture.mjs'
import { createSessionRules } from './session-dnr-fixture.mjs'

function harness(decision, failureMode = 'fail_open', secureBrowsing = null, navigationEnabled = true) {
  const updates = { dynamic: [], session: [] }
  const messages = []
  let navigationListener
  let committedListener
  let redirectListener
  let redirectFilter
  let requestListener
  let requestFilter
  const session = createSessionStorage()
  const sessionRules = createSessionRules()
  const browser = {
    runtime: { id: 'lgcmhecfokmbihbepahpgjkjgdhkddfk', getManifest: () => ({ version: '0.2.0' }), getURL: (path) => `chrome-extension://lgcmhecfokmbihbepahpgjkjgdhkddfk/${path}` },
    storage: { local: { get: async () => ({}), set: async () => {} }, session },
    declarativeNetRequest: {
      updateDynamicRules: async (update) => { updates.dynamic.push(update) },
      getSessionRules: sessionRules.getSessionRules,
      updateSessionRules: async (update) => {
        updates.session.push(update)
        await sessionRules.updateSessionRules(update)
      },
    },
    webNavigation: {
      onBeforeNavigate: { addListener: (listener) => { navigationListener = listener } },
      onCommitted: { addListener: (listener) => { committedListener = listener } },
    },
    webRequest: {
      onBeforeRequest: { addListener: (listener, filter) => { requestListener = listener; requestFilter = filter } },
      onBeforeRedirect: { addListener: (listener, filter) => { redirectListener = listener; redirectFilter = filter } },
    },
  }
  const native = { post: async (message) => {
    messages.push(message)
    return message.type === 'config'
      ? { status: 'observed', navigation_gate: { enabled: navigationEnabled, failure_mode: failureMode }, ...(secureBrowsing ? { secure_browsing: secureBrowsing } : {}) }
      : decision ? { status: 'observed', attempt_id: message.attempt_id, artifact_id: message.artifact_id, decision: typeof decision === 'function' ? decision(message) : decision }
        : { status: 'unavailable', reason_code: 'agent_unavailable' }
  } }
  return {
    browser, native, updates, messages, session, sessionRules,
    listener: () => navigationListener,
    commit: (details) => {
      if (!committedListener) return false
      committedListener(details)
      return true
    },
    redirectFilter: () => redirectFilter,
    redirect: (details) => redirectListener(details),
    requestFilter: () => requestFilter,
    request: (details) => {
      if (!requestListener) return false
      requestListener(details)
      return true
    },
  }
}

function exactAllowRule(id, tabID, url) {
  return {
    id, priority: 100,
    action: { type: 'allow' },
    condition: { regexFilter: `^${url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, tabIds: [tabID], resourceTypes: ['main_frame'] },
  }
}

async function seedException(context, id, tabID, url, expires = Date.now() + 30000) {
  await context.session.set({ [`themis.navigation.v1.exception.${id}`]: { tabID, url, expires } })
}

function sessionRuleExamples() {
  const url = 'https://allowed.example/restart?q=1'
  const canonical = exactAllowRule(1900000000, 36, url)
  return {
    url,
    canonical,
    owned: [
      canonical,
      exactAllowRule(1900000001, 36, url),
      { ...exactAllowRule(1900000002, 36, 'https://allowed.example/other'), condition: { regexFilter: '^https?://.*', tabIds: [36], resourceTypes: ['main_frame'] } },
      { ...exactAllowRule(1900000003, 36, 'https://allowed.example/blocked'), action: { type: 'block' } },
      { ...exactAllowRule(1900000004, 36, 'https://allowed.example/tabs'), condition: { regexFilter: '^https://allowed\\.example/tabs$', tabIds: [36, 37], resourceTypes: ['main_frame'] } },
      { ...exactAllowRule(1900000005, 36, 'https://allowed.example/frames'), condition: { regexFilter: '^https://allowed\\.example/frames$', tabIds: [36], resourceTypes: ['main_frame', 'sub_frame'] } },
      { ...exactAllowRule(1900000006, 36, 'https://allowed.example/noncanonical'), condition: { regexFilter: '^https://allowed.example/noncanonical$', tabIds: [36], resourceTypes: ['main_frame'] } },
      { ...exactAllowRule(1900000007, 36, 'https://allowed.example/foreign'), condition: { ...exactAllowRule(1900000007, 36, 'https://allowed.example/foreign').condition, initiatorDomains: ['foreign.example'] } },
    ],
    unrelated: [
      exactAllowRule(1800000000, 40, 'http://127.0.0.1:18800/source'),
      { id: 2000000000, priority: 1, action: { type: 'redirect', redirect: { extensionPath: '/navigation-gate.html' } }, condition: { regexFilter: '^https?://.*', resourceTypes: ['main_frame'] } },
      { id: 2000000100, priority: 2, action: { type: 'redirect', redirect: { transform: { queryTransform: { addOrReplaceParams: [{ key: 'safe', value: 'active' }] } } } }, condition: { requestDomains: ['google.com'], resourceTypes: ['main_frame'] } },
    ],
  }
}

test('navigation accepts only bounded HTTP(S) destinations without credentials', () => {
  assert.equal(normalizeNavigationURL('https://example.com/path#private'), 'https://example.com/path')
  for (const value of ['javascript:alert(1)', 'file:///C:/secret.txt', 'https://user:password@example.com/', '']) assert.throws(() => normalizeNavigationURL(value))
})

test('browser identity is normalized without retaining the full user agent', async () => {
  const { detectBrowserIdentity } = await import('../src/navigation.js')
  const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36'
  const edge = `${chrome} Edg/143.0.0.0`
  assert.deepEqual(detectBrowserIdentity(chrome), { family: 'Chrome', version: '143.0.0.0' })
  assert.deepEqual(detectBrowserIdentity(edge), { family: 'Edge', version: '143.0.0.0' })
  assert.deepEqual(detectBrowserIdentity('Mozilla/5.0 Firefox/145.0'), { family: 'Firefox', version: '145.0' })
  assert.deepEqual(detectBrowserIdentity('unrecognized sensitive user agent'), {})
  assert.equal(JSON.stringify(detectBrowserIdentity(chrome)).includes('Mozilla'), false)
})

test('navigation evidence includes normalized browser identity for the paired agent', async () => {
  const context = harness({ action: 'observe' })
  const controller = createNavigationController(context.native, context.browser, '0.2.3', { family: 'Chrome', version: '143.0.0.0' })
  await controller.configure()
  await controller.evaluate({ url: 'https://outlook.cloud.microsoft/' }, { tab: { id: 27 } })
  const message = context.messages.at(-1)
  assert.equal(message.browser_family, 'Chrome')
  assert.equal(message.browser_version, '143.0.0.0')
  assert.equal(Object.keys(message).some((key) => /user.?agent/i.test(key)), false)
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

test('navigation gate does not convert POST authentication flows into GET requests', async () => {
  const context = harness({ action: 'allow' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const rule = context.updates.dynamic.at(-1).addRules[0]
  assert.deepEqual(rule.condition.requestMethods, ['get'])
  const url = 'https://login.microsoftonline.com/common/login'
  assert.equal(context.request({ frameId: 0, tabId: 24, url, method: 'POST' }), true)
  assert.equal((await controller.current({}, { tab: { id: 24 } })).status, 'incomplete')
})

test('passive Audit observes Outlook without enabling the navigation gate', async () => {
  const context = harness({ action: 'observe' }, 'fail_open', null, false)
  const controller = createNavigationController(context.native, context.browser, '0.2.4', { family: 'Chrome', version: '159.0.0.0' })
  const configured = await controller.configure()
  assert.equal(configured.enabled, false)
  assert.equal(context.commit({ frameId: 0, tabId: 42, url: 'https://outlook.cloud.microsoft/' }), true)
  await new Promise((resolve) => setTimeout(resolve, 0))
  const audits = context.messages.filter((message) => message.capability === 'web_access_audit')
  assert.equal(audits.length, 1)
  assert.equal(audits[0].url, 'https://outlook.cloud.microsoft/')
  assert.equal(audits[0].action, 'connect')
  assert.equal(audits[0].browser_family, 'Chrome')
  assert.equal(audits[0].browser_version, '159.0.0.0')
})

test('passive Audit coalesces repeated observations of the same tab navigation', async () => {
  const context = harness({ action: 'observe' }, 'fail_open', null, false)
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const details = { frameId: 0, tabId: 43, url: 'https://outlook.cloud.microsoft/', method: 'GET' }
  context.commit(details)
  context.commit(details)
  context.commit(details)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(context.messages.filter((message) => message.capability === 'web_access_audit').length, 1)
})

test('committed Outlook navigation emits passive Audit without a webRequest observation', async () => {
  const context = harness({ action: 'observe' }, 'fail_open', null, false)
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  assert.equal(context.commit({ frameId: 0, tabId: 45, url: 'https://outlook.cloud.microsoft/' }), true)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(context.messages.filter((message) => message.capability === 'web_access_audit').length, 1)
})

test('passive Audit still observes an authorized gate navigation', async () => {
  const context = harness({ action: 'observe' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const url = 'https://outlook.cloud.microsoft/'
  const sender = { tab: { id: 44 } }
  await controller.evaluate({ url }, sender)
  assert.equal((await controller.permit({ url }, sender)).status, 'observed')
  const details = { frameId: 0, tabId: 44, url, method: 'GET' }
  context.commit(details)
  context.commit(details)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(context.messages.filter((message) => message.capability === 'web_access_audit').length, 1)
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
  await controller.authorizeOverride({ attempt_id: response.attempt_id }, { decision: { action: 'allow' } })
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


test('pre-request context recovers the destination when the redirect notification is missing', async () => {
  const context = harness({ action: 'allow' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const url = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=synthetic&prompt=select_account'
  assert.equal(context.request({ frameId: 0, tabId: 23, url, method: 'GET' }), true, 'main-frame pre-request listener is not registered')
  assert.deepEqual(context.requestFilter(), { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] })
  assert.deepEqual(await controller.current({}, { tab: { id: 23 } }), { status: 'observed', url })
  await controller.evaluate({ url }, { tab: { id: 23 } })
  assert.equal((await controller.permit({ url }, { tab: { id: 23 } })).status, 'observed')
  assert.equal((await controller.current({}, { tab: { id: 23 } })).status, 'incomplete')
})

test('redirect context recovers original URL without placing it in the gate address', async () => {
  const context = harness({ action: 'allow' })
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  assert.deepEqual(context.redirectFilter(), { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] })
  context.redirect({ frameId: 0, tabId: 11, url: 'http://allowed.example/path', redirectUrl: context.browser.runtime.getURL('navigation-gate.html') })
  assert.deepEqual(await controller.current({}, { tab: { id: 11 } }), { status: 'observed', url: 'http://allowed.example/path' })
  assert.equal((await controller.current({}, { tab: { id: 12 } })).status, 'incomplete')
  await controller.evaluate({ url: 'http://allowed.example/path' }, { tab: { id: 11 } })
  await controller.permit({ url: 'http://allowed.example/path' }, { tab: { id: 11 } })
  assert.equal((await controller.current({}, { tab: { id: 11 } })).status, 'incomplete')
})

test('redirect context and one-time Allow authorization survive controller restart', async () => {
  const context = harness({ action: 'allow' })
  const first = createNavigationController(context.native, context.browser)
  await first.configure()
  await context.redirect({
    frameId: 0,
    tabId: 21,
    url: 'http://unknown.example/path?q=1',
    redirectUrl: context.browser.runtime.getURL('navigation-gate.html'),
  })

  const second = createNavigationController(context.native, context.browser)
  await second.configure()
  assert.deepEqual(await second.current({}, { tab: { id: 21 } }), {
    status: 'observed',
    url: 'http://unknown.example/path?q=1',
  })
  const evaluated = await second.evaluate({ url: 'http://unknown.example/path?q=1' }, { tab: { id: 21 } })
  assert.equal(evaluated.decision.action, 'allow')

  const third = createNavigationController(context.native, context.browser)
  assert.equal((await third.permit({ url: 'http://unknown.example/other' }, { tab: { id: 21 } })).reason_code, 'navigation_authorization_required')
  assert.equal((await third.permit({ url: 'http://unknown.example/path?q=1' }, { tab: { id: 21 } })).status, 'observed')
  assert.equal((await third.permit({ url: 'http://unknown.example/path?q=1' }, { tab: { id: 21 } })).reason_code, 'navigation_authorization_required')
})

test('incomplete native responses follow signed failure mode and fail open with an authorized continuation', async () => {
  for (const [failureMode, expectedAction] of [['fail_open', 'allow'], ['fail_closed', 'block']]) {
    const context = harness({ action: 'allow' }, failureMode)
    const post = context.native.post.bind(context.native)
    context.native.post = async (message) => message.type === 'web_policy'
      ? { status: 'incomplete', reason_code: 'invalid_stream', attempt_id: message.attempt_id, artifact_id: message.artifact_id }
      : post(message)
    const controller = createNavigationController(context.native, context.browser)
    await controller.configure()
    const response = await controller.evaluate({ url: 'http://unknown.example/' }, { tab: { id: 22 } })
    assert.equal(response.decision.action, expectedAction)
    assert.equal(response.decision.reason_code, failureMode === 'fail_open' ? 'agent_unavailable_fail_open' : 'reputation_unavailable')
    const permitted = await controller.permit({ url: 'http://unknown.example/' }, { tab: { id: 22 } })
    assert.equal(permitted.status, failureMode === 'fail_open' ? 'observed' : 'incomplete')
  }
})


test('navigation requires session-rule inspection for safe worker recovery', async () => {
  const context = harness({ action: 'allow' })
  delete context.browser.declarativeNetRequest.getSessionRules
  const controller = createNavigationController(context.native, context.browser)
  const configured = await controller.configure()
  assert.equal(configured.enabled, false)
  assert.equal(configured.reason_code, 'navigation_unsupported')
})

test('worker reconstruction releases an owned Allow installed before release', async () => {
  const context = harness({ action: 'allow' })
  const url = 'https://allowed.example/restart?q=1'
  const first = createNavigationController(context.native, context.browser)
  await first.configure()
  await first.evaluate({ url }, { tab: { id: 30 } })
  await first.permit({ url }, { tab: { id: 30 } })
  const installed = context.sessionRules.dump()
  assert.equal(installed.length, 1)

  const second = createNavigationController(context.native, context.browser)
  await second.configure()
  assert.deepEqual(context.sessionRules.dump(), installed)
  await second.release({ frameId: 0, tabId: 30, url })
  assert.deepEqual(context.sessionRules.dump(), [])
})

test('worker reconstruction removes expired and unmanaged session Allow rules', async () => {
  const context = harness({ action: 'allow' })
  const expiredURL = 'https://allowed.example/expired'
  const unmanagedURL = 'https://allowed.example/unmanaged'
  context.sessionRules.seed([
    exactAllowRule(1900000000, 37, expiredURL),
    exactAllowRule(1900000001, 37, unmanagedURL),
  ])
  await seedException(context, 1900000000, 37, expiredURL, Date.now() - 1)
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  assert.deepEqual(context.sessionRules.dump(), [])
})

test('release waits for in-flight reconciliation after worker reconstruction', async () => {
  const context = harness({ action: 'allow' })
  const url = 'https://allowed.example/in-flight'
  context.sessionRules.seed([exactAllowRule(1900000000, 31, url)])
  let finishConfiguration
  const blocked = new Promise((resolve) => { finishConfiguration = resolve })
  const post = context.native.post.bind(context.native)
  context.native.post = async (message) => {
    if (message.type === 'config') await blocked
    return post(message)
  }
  const controller = createNavigationController(context.native, context.browser)
  const configuring = controller.configure()
  const released = controller.release({ frameId: 0, tabId: 31, url })
  let releaseFinished = false
  void released.then(() => { releaseFinished = true })
  await new Promise((resolve) => setImmediate(resolve))
  const finishedBeforeConfiguration = releaseFinished
  finishConfiguration()
  await Promise.all([configuring, released])
  assert.equal(finishedBeforeConfiguration, false)
  assert.deepEqual(context.sessionRules.dump(), [])
})

test('repeat navigation after reconstructed release requires fresh native evaluation', async () => {
  const context = harness({ action: 'allow' })
  const url = 'https://allowed.example/repeat'
  const first = createNavigationController(context.native, context.browser)
  await first.configure()
  await first.evaluate({ url }, { tab: { id: 32 } })
  await first.permit({ url }, { tab: { id: 32 } })
  const evaluations = () => context.messages.filter((message) => message.type === 'web_policy').length
  assert.equal(evaluations(), 1)

  const second = createNavigationController(context.native, context.browser)
  await second.configure()
  await second.release({ frameId: 0, tabId: 32, url })
  assert.deepEqual(context.sessionRules.dump(), [])
  await second.evaluate({ url }, { tab: { id: 32 } })
  assert.equal(evaluations(), 2)
  assert.equal((await second.permit({ url }, { tab: { id: 32 } })).status, 'observed')
  assert.equal(context.sessionRules.dump().length, 1)
})

test('a reconstructed exception does not collide with another exact URL permit', async () => {
  const context = harness({ action: 'allow' })
  const firstURL = 'https://allowed.example/first'
  const secondURL = 'https://allowed.example/second'
  const first = createNavigationController(context.native, context.browser)
  await first.configure()
  await first.evaluate({ url: firstURL }, { tab: { id: 33 } })
  await first.permit({ url: firstURL }, { tab: { id: 33 } })

  const second = createNavigationController(context.native, context.browser)
  await second.configure()
  await second.evaluate({ url: secondURL }, { tab: { id: 33 } })
  await second.permit({ url: secondURL }, { tab: { id: 33 } })
  const rules = context.sessionRules.dump()
  assert.deepEqual(rules.map((rule) => rule.id), [1900000000, 1900000001])
  assert.equal(new Set(rules.map((rule) => rule.id)).size, 2)
})

test('exception allocation wraps around and skips reconstructed rule IDs', async () => {
  const context = harness({ action: 'allow' })
  context.sessionRules.seed([
    exactAllowRule(1900000000, 34, 'https://allowed.example/first'),
    exactAllowRule(1999999999, 34, 'https://allowed.example/last'),
  ])
  await seedException(context, 1900000000, 34, 'https://allowed.example/first')
  await seedException(context, 1999999999, 34, 'https://allowed.example/last')
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  const url = 'https://allowed.example/after-wrap'
  await controller.evaluate({ url }, { tab: { id: 34 } })
  await controller.permit({ url }, { tab: { id: 34 } })
  assert.deepEqual(context.sessionRules.dump().map((rule) => rule.id), [1900000000, 1900000001, 1999999999])
})

test('enabled reconciliation removes malformed and duplicate owned rules only', async () => {
  const context = harness({ action: 'allow' })
  const example = sessionRuleExamples()
  context.sessionRules.seed([...example.owned, ...example.unrelated])
  await seedException(context, example.canonical.id, 36, example.url)
  const controller = createNavigationController(context.native, context.browser)
  await controller.configure()
  assert.deepEqual(context.sessionRules.dump(), [example.unrelated[0], example.canonical, ...example.unrelated.slice(1)])
  await controller.release({ frameId: 0, tabId: 36, url: example.url })
  assert.deepEqual(context.sessionRules.dump(), example.unrelated)
})

test('disabled cleanup removes every browser-owned rule and preserves unrelated rules', async () => {
  const context = harness({ action: 'allow' })
  const example = sessionRuleExamples()
  context.sessionRules.seed([...example.owned, ...example.unrelated])
  const post = context.native.post.bind(context.native)
  context.native.post = async (message) => {
    const response = await post(message)
    return message.type === 'config'
      ? { ...response, navigation_gate: { ...response.navigation_gate, enabled: false } }
      : response
  }
  const controller = createNavigationController(context.native, context.browser)
  const configured = await controller.configure()
  assert.equal(configured.enabled, false)
  assert.deepEqual(context.sessionRules.dump(), example.unrelated)
  const removed = context.updates.session.flatMap((update) => update.removeRuleIds || [])
  for (const rule of example.owned) assert.ok(removed.includes(rule.id), `owned rule ${rule.id} was not removed`)
})
