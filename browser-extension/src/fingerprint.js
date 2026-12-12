export function canonicalPrompt(text) {
  return String(text).replace(/\r\n?/g, '\n').normalize('NFC').replace(/[\u200B\u200C]+$/g, '')
}

export async function digestHex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, '0')).join('')
}

export async function promptFingerprint(text) {
  return digestHex(new TextEncoder().encode(`themis-browser-prompt-v1\0${canonicalPrompt(text)}`))
}

// Transport integrity covers the exact bytes sent to the endpoint. The
// canonical prompt fingerprint is a separate correlation-only identity.
export async function promptTransportDigest(text) {
  return digestHex(new TextEncoder().encode(String(text)))
}
