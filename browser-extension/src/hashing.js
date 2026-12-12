import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

export function createSha256() {
  const state = sha256.create()
  return {
    update(chunk) {
      state.update(chunk)
      return this
    },
    digestHex() {
      return bytesToHex(state.digest())
    },
  }
}
