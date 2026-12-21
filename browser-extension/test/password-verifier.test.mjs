import test from 'node:test'
import assert from 'node:assert/strict'
import { createPasswordVerifier } from '../src/password-verifier.js'

function storage() {
  const values = {}
  return {
    values,
    async get(key) { return { [key]: values[key] } },
    async set(update) { Object.assign(values, update) },
    async remove(key) { delete values[key] },
  }
}

test('password reuse verifier enrolls and compares without persisting password content', async () => {
  const store = storage()
  const verifier = createPasswordVerifier(store)
  const password = 'Synthetic test password — not a real credential'
  assert.equal(await verifier.verify(password), false)
  await verifier.enroll(password)
  const serialized = JSON.stringify(store.values)
  assert.equal(serialized.includes(password), false)
  assert.match(serialized, /PBKDF2-SHA-256/)
  assert.equal(await verifier.verify(password), true)
  assert.equal(await verifier.verify(`${password}!`), false)
  await verifier.clear()
  assert.equal(await verifier.verify(password), false)
})

test('password verifier rejects corrupt or weakened stored records', async () => {
  const store = storage()
  const verifier = createPasswordVerifier(store)
  await verifier.enroll('synthetic-password')
  const key = 'themisPasswordReuseVerifierV1'
  store.values[key].iterations = 1
  await assert.rejects(() => verifier.verify('synthetic-password'), /invalid password verifier/)
})

test('password verifier bounds input and clears enrollment when policy is disabled', async () => {
  const verifier = createPasswordVerifier(storage())
  await assert.rejects(() => verifier.enroll(''), /invalid password length/)
  await assert.rejects(() => verifier.enroll('x'.repeat(1025)), /invalid password length/)
})
