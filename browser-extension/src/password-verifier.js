const storageKey = 'themisPasswordReuseVerifierV1'
const iterations = 310000

function encode(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function decode(value, length) {
  const binary = atob(value)
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0))
  if (bytes.length !== length) throw new Error('invalid password verifier')
  return bytes
}

function validPassword(value) {
  if (typeof value !== 'string' || !value.length || value.length > 1024) throw new Error('invalid password length')
  return new TextEncoder().encode(value)
}

async function derive(subtle, password, salt, rounds) {
  const key = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: rounds }, key, 256))
}

function sameBytes(left, right) {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index]
  return difference === 0
}

export function createPasswordVerifier(storage, subtle = crypto.subtle, random = crypto) {
  async function enroll(password) {
    const bytes = validPassword(password)
    const salt = random.getRandomValues(new Uint8Array(16))
    const digest = await derive(subtle, bytes, salt, iterations)
    const record = { version: 1, kdf: 'PBKDF2-SHA-256', iterations, salt: encode(salt), digest: encode(digest), updated_at: new Date().toISOString() }
    await storage.set({ [storageKey]: record })
    return { enrolled: true }
  }

  async function verify(password) {
    const bytes = validPassword(password)
    const stored = await storage.get(storageKey)
    const record = stored[storageKey]
    if (!record) return false
    if (record.version !== 1 || record.kdf !== 'PBKDF2-SHA-256' || record.iterations !== iterations || typeof record.salt !== 'string' || typeof record.digest !== 'string') throw new Error('invalid password verifier')
    const actual = await derive(subtle, bytes, decode(record.salt, 16), iterations)
    return sameBytes(actual, decode(record.digest, 32))
  }

  async function clear() {
    await storage.remove(storageKey)
  }

  return { enroll, verify, clear }
}
