# Browser Sensor Navigation Continuation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make verified-unknown Allow decisions and other browser navigation decisions continue reliably without a stuck `Checking this destination` page or a missing-context `Invalid request` page.

**Architecture:** Add a small session-persistent state module for redirect destinations, native attempts, and one-time authorizations. Keep policy evaluation in the existing controller and native agent, treat unusable native responses according to the signed failure mode, and preserve exact-URL, tab-bound, one-time DNR exceptions.

**Tech Stack:** Chrome Manifest V3, Node.js 24 test runner, esbuild, `chrome.storage.session`, declarativeNetRequest, existing Chrome/Edge CDP acceptance fixtures.

## Global Constraints

- Preserve extension ID `lgcmhecfokmbihbepahpgjkjgdhkddfk` and existing manifest permissions.
- Add no runtime dependency; use the existing browser APIs and Node test runner.
- Never put a destination URL in the gate page address, ordinary logs, or Management evidence beyond the existing privacy-safe navigation event contract.
- Authorization remains exact-URL, tab-bound, expires within 30 seconds, and is consumed once.
- Block and Ask behavior must not be weakened. A native response without a usable decision follows the configured `fail_open` or `fail_closed` behavior.
- Do not change production endpoint policy, browser registration, installed extension, or remote containers during implementation and isolated acceptance.
- Browser acceptance uses only loopback-mapped synthetic `.example` destinations and the existing disposable native-messaging host.
- This is the first independently deployable plan from `docs/superpowers/specs/2026-12-23-ai-url-classification-design.md`. URL classification, sandbox fetching, shared model skills, and Behavior intent are later plans.
- Run every `git add`/`git commit` command from the repository root; run test/build commands from the directory stated in the step.

## File Structure

- Create `browser-extension/src/navigation-state.js`: serialized, TTL-bound session persistence for navigation context and authorization.
- Create `browser-extension/test/storage-session-fixture.mjs`: realistic in-memory `chrome.storage.session` test double shared by tests.
- Create `browser-extension/test/navigation-state.test.mjs`: persistence, expiry, exact-match, consumption, and bounds tests.
- Modify `browser-extension/src/navigation.js`: use session state, recover redirect context, and normalize unusable native responses.
- Modify `browser-extension/src/service-worker.js`: await asynchronous override authorization.
- Modify `browser-extension/test/navigation.test.mjs`: worker-restart and unusable-native-response regressions; async controller assertions.
- Modify `browser-extension/test/navigation-override.test.mjs`: preserve native Ask override behavior through the async boundary.
- Create untracked acceptance evidence under `.cache/browser-navigation-continuation-2026-12-23/`.

---

### Task 1: Add the Shared Session Fixture and Failing Controller Regressions

**Files:**
- Create: `browser-extension/test/storage-session-fixture.mjs`
- Modify: `browser-extension/test/navigation.test.mjs`

**Interfaces:**
- Produces: `createSessionStorage()` implementing `get`, `set`, `remove`, and `dump` for test browser doubles.
- Consumes: existing `harness()` and `createNavigationController()` APIs.

- [ ] **Step 1: Create the storage fixture**

Create `browser-extension/test/storage-session-fixture.mjs`:

```js
export function createSessionStorage() {
  let values = {}
  const copy = (value) => value === undefined ? undefined : structuredClone(value)
  return {
    async get(key) {
      if (key === null) return copy(values)
      if (typeof key === 'string') return Object.hasOwn(values, key) ? { [key]: copy(values[key]) } : {}
      const result = {}
      for (const item of key || []) if (Object.hasOwn(values, item)) result[item] = copy(values[item])
      return result
    },
    async set(update) {
      values = { ...values, ...copy(update) }
    },
    async remove(keys) {
      for (const key of Array.isArray(keys) ? keys : [keys]) delete values[key]
    },
    dump() {
      return copy(values)
    },
  }
}
```

- [ ] **Step 2: Add the fixture to the navigation harness and await async APIs**

Add to `browser-extension/test/navigation.test.mjs`:

```js
import { createSessionStorage } from './storage-session-fixture.mjs'
```

Inside `harness()`, before the browser double:

```js
const session = createSessionStorage()
```

Replace the browser storage double with:

```js
storage: { local: { get: async () => ({}), set: async () => {} }, session },
```

Add `session` to the harness return object:

```js
return { browser, native, updates, messages, session, listener: () => navigationListener, redirectFilter: () => redirectFilter, redirect: (details) => redirectListener(details) }
```

Change the existing Ask authorization call to:

```js
await controller.authorizeOverride({ attempt_id: response.attempt_id }, { decision: { action: 'allow' } })
```

Change every existing `controller.current(...)` assertion to `await controller.current(...)`. In particular, the final redirect-context assertions become:

```js
assert.deepEqual(await controller.current({}, { tab: { id: 11 } }), { status: 'observed', url: 'http://allowed.example/path' })
assert.equal((await controller.current({}, { tab: { id: 12 } })).status, 'incomplete')
await controller.evaluate({ url: 'http://allowed.example/path' }, { tab: { id: 11 } })
await controller.permit({ url: 'http://allowed.example/path' }, { tab: { id: 11 } })
assert.equal((await controller.current({}, { tab: { id: 11 } })).status, 'incomplete')
```

- [ ] **Step 3: Write the worker-restart regression**

Append to `navigation.test.mjs`:

```js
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
```

- [ ] **Step 4: Write the unusable-native-response regression**

Append to `navigation.test.mjs`:

```js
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
```

- [ ] **Step 5: Run the focused tests and prove the regressions fail**

Run from `browser-extension`:

```bash
node --test test/navigation.test.mjs
```

Expected before implementation: FAIL. The restarted controller returns `navigation_context_unavailable`/`Invalid request` context, and the incomplete native response has no usable Allow decision or authorization.

- [ ] **Step 6: Commit the reproduction**

```bash
git add browser-extension/test/storage-session-fixture.mjs browser-extension/test/navigation.test.mjs
git commit -m "test: reproduce browser navigation continuation failures"
```

---

### Task 2: Implement the Session-Persistent Navigation State Store

**Files:**
- Create: `browser-extension/src/navigation-state.js`
- Create: `browser-extension/test/navigation-state.test.mjs`
- Consume: `browser-extension/test/storage-session-fixture.mjs`

**Interfaces:**
- Produces: `createNavigationState(browser = chrome, now = () => Date.now())`.
- Methods: `putDestination`, `destination`, `takeDestination`, `putAttempt`, `attempt`, `authorize`, `takeAuthorization`, `prune`, and `clear`.
- All methods return Promises. Destination and authorization lookups return records or `undefined`; expired and consumed records are absent.

- [ ] **Step 1: Write failing state-store tests**

Create `browser-extension/test/navigation-state.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { createNavigationState } from '../src/navigation-state.js'
import { createSessionStorage } from './storage-session-fixture.mjs'

function setup() {
  const session = createSessionStorage()
  const browser = { storage: { session } }
  let time = 1000
  return { browser, now: () => time, advance: (milliseconds) => { time += milliseconds } }
}

test('destination, attempt, and exact-URL authorization persist across store instances', async () => {
  const context = setup()
  const first = createNavigationState(context.browser, context.now)
  await first.putDestination(7, 'https://unknown.example/path?q=1', 31000)
  await first.putAttempt('attempt-1', { tabID: 7, url: 'https://unknown.example/path?q=1', expires: 31000 })
  await first.authorize(7, 'https://unknown.example/path?q=1', 'attempt-1', 31000)

  const second = createNavigationState(context.browser, context.now)
  assert.deepEqual(await second.destination(7), { url: 'https://unknown.example/path?q=1', expires: 31000 })
  assert.deepEqual(await second.attempt('attempt-1'), { tabID: 7, url: 'https://unknown.example/path?q=1', expires: 31000 })
  assert.equal(await second.takeAuthorization(7, 'https://unknown.example/other'), undefined)
  assert.deepEqual(await second.takeAuthorization(7, 'https://unknown.example/path?q=1'), { url: 'https://unknown.example/path?q=1', attemptID: 'attempt-1', expires: 31000 })
  assert.equal(await second.takeAuthorization(7, 'https://unknown.example/path?q=1'), undefined)
  assert.deepEqual(await second.takeDestination(7), { url: 'https://unknown.example/path?q=1', expires: 31000 })
  assert.equal(await second.destination(7), undefined)
})

test('expired records cannot authorize navigation and clear removes all state', async () => {
  const context = setup()
  const state = createNavigationState(context.browser, context.now)
  await state.putDestination(8, 'https://unknown.example/', 2000)
  await state.putAttempt('attempt-expired', { tabID: 8, url: 'https://unknown.example/', expires: 2000 })
  await state.authorize(8, 'https://unknown.example/', 'attempt-expired', 2000)
  context.advance(1001)
  assert.equal(await state.destination(8), undefined)
  assert.equal(await state.attempt('attempt-expired'), undefined)
  assert.equal(await state.takeAuthorization(8, 'https://unknown.example/'), undefined)

  await state.putDestination(9, 'https://example.com/', 31000)
  await state.clear()
  assert.equal(await state.destination(9), undefined)
})

test('stored records are bounded by earliest expiry', async () => {
  const context = setup()
  const state = createNavigationState(context.browser, context.now)
  for (let index = 0; index < 260; index++) {
    await state.putAttempt(`attempt-${index}`, { tabID: 1, url: `https://example.com/${index}`, expires: 31000 + index })
  }
  await state.prune()
  assert.equal(await state.attempt('attempt-0'), undefined)
  assert.equal((await state.attempt('attempt-259')).url, 'https://example.com/259')
})

test('concurrent takes across store instances consume authorization once', async () => {
  const context = setup()
  const first = createNavigationState(context.browser, context.now)
  const second = createNavigationState(context.browser, context.now)
  await first.authorize(10, 'https://unknown.example/once', 'attempt-once', 31000)
  const results = await Promise.all([
    first.takeAuthorization(10, 'https://unknown.example/once'),
    second.takeAuthorization(10, 'https://unknown.example/once'),
  ])
  assert.equal(results.filter(Boolean).length, 1)
  assert.equal(await second.takeAuthorization(10, 'https://unknown.example/once'), undefined)
})

test('authorization lifetime is capped at 30 seconds', async () => {
  const context = setup()
  const state = createNavigationState(context.browser, context.now)
  await state.authorize(11, 'https://unknown.example/short-lived', 'attempt-long', 61000)
  context.advance(30001)
  assert.equal(await state.takeAuthorization(11, 'https://unknown.example/short-lived'), undefined)
})
```

Run:

```bash
node --test test/navigation-state.test.mjs
```

Expected: FAIL with `ERR_MODULE_NOT_FOUND` for `../src/navigation-state.js`.

- [ ] **Step 2: Implement the complete state store**

Create `browser-extension/src/navigation-state.js`:

```js
const prefix = 'themis.navigation.v1.'
const maximumRecords = 256
const maximumAuthorizationLifetime = 30000
let navigationStateQueue = Promise.resolve()
const destinationKey = (tabID) => `${prefix}destination.${tabID}`
const attemptKey = (attemptID) => `${prefix}attempt.${attemptID}`

async function authorizationKey(tabID, url) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${tabID}\n${url}`))
  const hex = [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, '0')).join('')
  return `${prefix}authorization.${hex}`
}

function fresh(record, now) {
  return record && Number.isFinite(record.expires) && record.expires > now
}

export function createNavigationState(browser = chrome, now = () => Date.now()) {
  function schedule(operation) {
    const result = navigationStateQueue.then(operation, operation)
    navigationStateQueue = result.catch(() => undefined)
    return result
  }
  async function getRecord(key) {
    const values = await browser.storage.session.get(key)
    const record = values[key]
    if (record && !fresh(record, now())) {
      await browser.storage.session.remove(key)
      return undefined
    }
    return record
  }
  function putRecord(key, record) {
    return schedule(() => browser.storage.session.set({ [key]: record }))
  }
  function takeRecord(key, expectedURL = '') {
    return schedule(async () => {
      const record = await getRecord(key)
      await browser.storage.session.remove(key)
      if (!record || expectedURL && record.url !== expectedURL) return undefined
      return record
    })
  }
  return {
    putDestination(tabID, url, expires) {
      return putRecord(destinationKey(tabID), { url, expires })
    },
    destination(tabID) {
      return schedule(() => getRecord(destinationKey(tabID)))
    },
    takeDestination(tabID) {
      return takeRecord(destinationKey(tabID))
    },
    putAttempt(attemptID, record) {
      return putRecord(attemptKey(attemptID), { ...record })
    },
    attempt(attemptID) {
      return schedule(() => getRecord(attemptKey(attemptID)))
    },
    async authorize(tabID, url, attemptID, expires) {
      const key = await authorizationKey(tabID, url)
      const boundedExpires = Math.min(expires, now() + maximumAuthorizationLifetime)
      return putRecord(key, { url, attemptID, expires: boundedExpires })
    },
    async takeAuthorization(tabID, url) {
      const key = await authorizationKey(tabID, url)
      return takeRecord(key, url)
    },
    prune() {
      return schedule(async () => {
        const values = await browser.storage.session.get(null)
        const entries = Object.entries(values).filter(([key]) => key.startsWith(prefix))
        const expired = entries.filter(([, record]) => !fresh(record, now())).map(([key]) => key)
        if (expired.length) await browser.storage.session.remove(expired)
        for (const kind of ['destination', 'attempt', 'authorization']) {
          const active = entries.filter(([key, record]) => key.startsWith(`${prefix}${kind}.`) && fresh(record, now()))
            .sort((left, right) => left[1].expires - right[1].expires)
          const excess = active.slice(0, Math.max(0, active.length - maximumRecords)).map(([key]) => key)
          if (excess.length) await browser.storage.session.remove(excess)
        }
      })
    },
    clear() {
      return schedule(async () => {
        const values = await browser.storage.session.get(null)
        const keys = Object.keys(values).filter((key) => key.startsWith(prefix))
        if (keys.length) await browser.storage.session.remove(keys)
      })
    },
  }
}
```

- [ ] **Step 3: Run the state tests**

```bash
node --test test/navigation-state.test.mjs
```

Expected: all five tests PASS.

- [ ] **Step 4: Commit the state module**

```bash
git add browser-extension/src/navigation-state.js browser-extension/test/navigation-state.test.mjs
git commit -m "feat: persist browser navigation state across worker restarts"
```

---

### Task 3: Integrate Session Recovery and Failure-Mode Continuation

**Files:**
- Modify: `browser-extension/src/navigation.js`
- Modify: `browser-extension/src/service-worker.js`
- Modify: `browser-extension/test/navigation-override.test.mjs`: use the real session fixture and assert the post-override one-time permit.

**Interfaces:**
- Consumes every state method from Task 2.
- `controller.current(...)` and `controller.authorizeOverride(...)` are asynchronous.
- Existing `evaluate`, `permit`, `configure`, `settings`, and native message schemas remain unchanged.

- [ ] **Step 1: Confirm the controller regressions still fail before integration**

Run from `browser-extension`:

```bash
node --test test/navigation.test.mjs
```

Expected: the two Task 1 regressions still FAIL; the state-store tests pass independently.

- [ ] **Step 2: Replace volatile destination/attempt/authorization maps**

Add to `navigation.js`:

```js
import { createNavigationState } from './navigation-state.js'
```

After the capability check in `createNavigationController()`, retain `exceptions` and `nextExceptionID`, but replace `pendingDestinations`, `attempts`, and `authorizations` with:

```js
const state = createNavigationState(browser)
const exceptions = new Map()
```

Do not create a second `exceptions` map if the existing declaration is retained.

Replace `clearExceptions()` and `prune()` with:

```js
async function clearExceptions() {
  const ids = [...exceptions.values()]
  exceptions.clear()
  await state.clear()
  if (ids.length) await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: ids })
}

async function prune() {
  await state.prune()
}
```

- [ ] **Step 3: Persist redirect context and make current asynchronously recoverable**

Replace `captureRedirect()` and `current()` with:

```js
function captureRedirect(details) {
  if (details.frameId !== 0 || !Number.isInteger(details.tabId) || !details.redirectUrl?.startsWith(browser.runtime.getURL('navigation-gate.html'))) return
  try {
    const url = normalizeNavigationURL(details.url)
    void state.putDestination(details.tabId, url, Date.now() + 30000).catch(() => undefined)
  } catch { /* non-HTTP redirects are not accepted */ }
}

async function current(_message, sender) {
  const tabID = sender?.tab?.id
  if (!Number.isInteger(tabID)) return { status: 'incomplete', reason_code: 'navigation_context_unavailable' }
  const deadline = Date.now() + 2000
  for (;;) {
    const record = await state.destination(tabID)
    if (record) return { status: 'observed', url: record.url }
    if (Date.now() >= deadline) return { status: 'incomplete', reason_code: 'navigation_context_unavailable' }
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
}
```

This bounded retry covers the redirect-event/storage-write race without exposing the destination in the gate address.

- [ ] **Step 4: Treat unusable native responses according to failure mode**

In `evaluate()`, replace the current `if (!response || response.status === 'unavailable')` condition with:

```js
if (!response || response.status === 'unavailable' || !['allow', 'observe', 'block', 'warn'].includes(response?.decision?.action)) {
  response = {
    ...(response || {}), attempt_id: attemptID, navigation_gate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled },
    decision: failureMode === 'fail_closed'
      ? { action: 'block', reason_code: 'reputation_unavailable', override_allowed: false }
      : { action: 'allow', reason_code: 'agent_unavailable_fail_open', override_allowed: false },
  }
}
```

Replace the final pruning/attempt/authorization section of `evaluate()` with:

```js
await prune()
const expires = Date.now() + 30000
await state.putAttempt(attemptID, { tabID, url, expires })
if (['allow', 'observe'].includes(response?.decision?.action)) await state.authorize(tabID, url, attemptID, expires)
return response
```

- [ ] **Step 5: Persist Ask override authorization**

Replace `authorizeOverride()` with:

```js
async function authorizeOverride(message, response) {
  if (response?.decision?.action !== 'allow') return
  const attempt = await state.attempt(message.attempt_id)
  if (!attempt || attempt.expires <= Date.now()) return
  await state.authorize(attempt.tabID, attempt.url, message.attempt_id, attempt.expires)
}
```

In `service-worker.js`, replace the navigation override call with:

```js
await navigation.authorizeOverride({ attempt_id: attemptID, artifact_id: warning.artifact_id }, response)
```

Keep the following `downloads.authorizeOverride(...)` call unchanged.

In `navigation-override.test.mjs`, add:

```js
import { createSessionStorage } from './storage-session-fixture.mjs'
```

Inside the test, before the Chrome double:

```js
const session = createSessionStorage()
```

Replace its non-persistent session double with:

```js
session,
```

After the existing native override assertions, append:

```js
const permitted = await request({ type: 'themis.navigation.permit', url: 'https://ask.example/' }, { tab: { id: 7 } })
assert.equal(permitted.status, 'observed')
const replay = await request({ type: 'themis.navigation.permit', url: 'https://ask.example/' }, { tab: { id: 7 } })
assert.equal(replay.reason_code, 'navigation_authorization_required')
```

Expected: the service worker awaits persisted override authorization before responding, the first exact-URL permit succeeds, and replay is rejected.

- [ ] **Step 6: Consume persisted authorization and redirect context in permit**

In `permit()`, replace the in-memory authorization lookup and destination deletion with:

```js
const authorization = await state.takeAuthorization(tabID, url)
if (!authorization || authorization.expires <= Date.now()) return { status: 'incomplete', reason_code: 'navigation_authorization_required' }
await state.takeDestination(tabID)
```

Retain the existing exact-URL `exceptions` rule creation, rule-ID allocation, and `release()` behavior.

- [ ] **Step 7: Run all Browser Sensor tests**

Run from `browser-extension`:

```bash
npm test
```

Expected: all existing tests plus the new state, restart, exact-URL, one-time, Ask override, and failure-mode regressions PASS.

- [ ] **Step 8: Commit the integrated fix**

```bash
git add browser-extension/src/navigation.js browser-extension/src/service-worker.js browser-extension/test/navigation.test.mjs browser-extension/test/navigation-override.test.mjs
git commit -m "fix: recover browser navigation continuation state"
```

---

### Task 4: Build and Execute Controlled Chrome and Edge Acceptance

**Files:**
- Build: `browser-extension/dist/` and `browser-extension/unpacked/`
- Read: workspace `docs/superpowers/plans/2026-12-23-controlled-browser-navigation-acceptance.md`
- Create: `.cache/browser-navigation-continuation-2026-12-23/acceptance-results.md`
- Do not modify: production `com.prismaedge.themis` registrations or remote production services

**Interfaces:**
- Consumes the corrected unpacked sensor and existing isolated native host `com.prismaedge.themis.acceptance`.
- Produces browser evidence for verified-unknown continuation plus the existing Allow/Block/Ask/category/failure matrix.

- [ ] **Step 1: Run the complete build and package gates**

Run from `browser-extension`:

```bash
npm test
npm run build:unpacked
```

Run from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer/tests/unpacked-browser-package.test.ps1
```

Expected: all tests pass, the established extension ID is preserved, and the unpacked package/installer wiring passes.

- [ ] **Step 2: Start the isolated acceptance stack with the corrected candidate**

Use the existing workspace runbook `docs/superpowers/plans/2026-12-23-controlled-browser-navigation-acceptance.md`, Tasks 1–4, with these explicit substitutions:

- Pin the source to this plan's final source commit instead of the historical `7f49e2a76599fcf710641412bf7943e478355ed2` acceptance commit.
- Use a new disposable fixture directory `.cache/browser-navigation-continuation-2026-12-23` and new browser profile directories with the `continuation` prefix.
- Build the isolated agent from the current source, but do not change its version string or production installation.
- Use only `com.prismaedge.themis.acceptance` for the disposable browser sensor. Keep `COMSPEC=C:\Windows\System32\cmd.exe` in both browser launch environments.
- Keep the existing `--host-resolver-rules=MAP *.example 127.0.0.1` and HTTP-source bootstrap. Do not start gated acceptance from `about:blank`.

Expected: isolated Management/provider/agent are healthy, both browsers expose the corrected Themis service worker, native navigation is enabled only in the isolated environment, and downloads remain disabled.

- [ ] **Step 3: Verify real-browser verified-unknown continuation**

Before browser navigation, prove that the destination is a verified provider miss rather than an outage:

```bash
curl -fsS -X POST -H 'Authorization: Bearer acceptance-provider-token' -H 'Content-Type: application/json' \
  -d '{"url":"http://unknown.example:18800/"}' http://127.0.0.1:18790/v1/verdict

curl -fsS -X POST -H 'Authorization: Bearer acceptance-native-token' -H 'Content-Type: application/json' \
  -d '{"schema_version":1,"type":"web_policy","attempt_id":"00000000-0000-4000-8000-000000000001","artifact_id":"00000000-0000-4000-8000-000000000002","provider":"browser","action":"connect","artifact_kind":"navigation","extension_version":"0.2.0","extension_id":"lgcmhecfokmbihbepahpgjkjgdhkddfk","media_type":"","declared_size":0,"url":"http://unknown.example:18800/","capability":"navigation"}' \
  http://127.0.0.1:18765/v1/browser/observations
```

Expected: provider `categories=["unknown"]`; native `decision.action="allow"`, `decision.reason_code="no_matching_policy"`, and `url_verdict.status="verified"`. Do not continue if the verdict is unavailable or stale.

From the real HTTP source page in each browser, run:

```bash
for port in 19222 19224; do
  CDP_PORT="$port" node .cache/browser-acceptance/cdp-navigate-page.mjs 'http://unknown.example:18800/'
  CDP_PORT="$port" node .cache/browser-acceptance/cdp-wait-text.mjs 'unknown.example:18800' 'Synthetic destination reached'
done
```

Expected in Chrome and Edge within the helper's bounded timeout:

- The accepted synthetic page renders.
- Neither `Checking this destination` nor `Invalid request` remains displayed.
- The provider verdict was verified `unknown`; this is not an outage fail-open result.
- The destination server records the expected root request after the native Allow and one-time exception, with no cross-path authorization.

- [ ] **Step 4: Re-run the existing isolation matrix and restart-sensitive regression evidence**

Execute the existing runbook's Allow, Block, Ask Cancel, blank justification, justified Continue, exact-URL, one-time, category, Zero Phishing, evidence-privacy, cache, and provider-outage assertions against the corrected candidate.

Also require the automated restarted-controller test and unusable-native-response test by name:

```bash
cd themis-updated/browser-extension
node --test --test-name-pattern='redirect context and one-time Allow authorization survive controller restart|incomplete native responses follow signed failure mode' test/navigation.test.mjs
```

Expected: both named tests PASS in addition to the real-browser matrix. Native-only or unit-only success is not sufficient for the final GO decision.

- [ ] **Step 5: Clean up and record GO/NO-GO**

Stop Chrome, Edge, the isolated agent, isolated Management, isolated provider, and destination server. Remove only the two `com.prismaedge.themis.acceptance` HKCU registrations and verify the production `com.prismaedge.themis` registration remains present.

Write `.cache/browser-navigation-continuation-2026-12-23/acceptance-results.md` with:

- Source commit, browser versions, extension ID, isolated policy hash, and native host identity.
- Verified-unknown Chrome and Edge results and destination-contact counts.
- Existing matrix results, including Block/Ask and exact one-time behavior.
- Restart and unusable-native-response regression results.
- Cleanup and unchanged-production verification.
- **GO** only if every required result passes; otherwise **NO-GO** with the exact failed scenario and no production rollout.

Production deployment, endpoint package versioning, installer publication, and canary policy changes remain a separately approved rollout.

---

## Self-Review Checklist

- The two observed UI states map to explicit failing regressions and implementation changes.
- Session state survives controller/MV3 worker reconstruction before context recovery and before permit.
- Native `invalid_stream` and other decision-less responses cannot leave the gate without a usable action.
- Allow/Observe continuation remains exact-URL, tab-bound, expiring, and one-time.
- Block, Ask, declared native override binding, and failure-closed behavior retain regression gates.
- The state store contains no page content, prompts, credentials, or new telemetry.
- Real Chrome and Edge verified-unknown continuation is required; native policy alone cannot establish success.
- AI classification, webpage fetching, shared model skills, and Behavior intent are deliberately left to subsequent independently testable plans.


---

## Final Review Addendum: Owned Session-DNR Rule Recovery

The final whole-branch review identified a remaining MV3 lifecycle gap after Task 4. The original plan retained the volatile `exceptions` map and allocator, which was insufficient when a worker was reconstructed after `permit()` installed a browser-session Allow rule but before `release()` removed it.

The approved correction must:

- Add `getSessionRules()` to the required navigation capability boundary.
- Reconstruct owned exception mappings from browser-session rules during `configure()`.
- Trust only rules in the owned ID range `1900000000`–`1999999999` with `action.type="allow"`, exactly one tab ID, `main_frame`, and a canonical exact-URL regex that round-trips through `regexExact()` and `normalizeNavigationURL()`.
- Remove malformed, foreign-shaped, or duplicate owned rules rather than leaving an unreleasable Allow.
- Allocate the next unused rule ID without collisions, including after wraparound.
- Make `release()` wait for in-flight configuration/reconciliation before looking up an exception.
- Make disabled-policy cleanup remove every owned session-rule ID returned by the browser, not only IDs present in worker memory.
- Preserve the existing gate and Safe Search rule IDs outside the owned exception range.

Add a stateful session-DNR fixture and regressions for:

1. Restart after `permit()` but before `release()`, followed by successful release and stale-rule removal.
2. Repeated navigation requiring fresh native evaluation after reconstruction.
3. Collision-free allocation when a reconstructed rule survives and another exact URL is permitted.
4. Disabled-policy cleanup after reconstruction, including malformed/duplicate owned rules and preservation of unrelated session rules.
5. Full existing Browser Sensor coverage with no change to Block, Ask, exact-URL, one-time, or failure-mode semantics.

Run focused tests and the complete Browser Sensor suite. Use the existing isolated Chrome/Edge CDP fixtures for a targeted worker-stop-after-permit continuation check where the installed rule can be inspected after worker reconstruction; record actual evidence and do not claim a browser result from unit tests alone. Production configuration and registrations remain unchanged.
