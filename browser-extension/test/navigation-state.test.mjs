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
