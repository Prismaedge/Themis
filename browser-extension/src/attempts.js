export const CHUNK_BYTES = 256 * 1024

function messageBase(attempt, type) {
  return {
    schema_version: 1,
    type,
    attempt_id: attempt.attempt_id,
    artifact_id: attempt.artifact_id,
    provider: attempt.provider,
    action: attempt.action,
    artifact_kind: attempt.artifact_kind,
    extension_version: attempt.extension_version,
    extension_id: attempt.extension_id,
    media_type: attempt.media_type,
    declared_size: attempt.declared_size,
    sequence: attempt.next_sequence,
    file_extension: attempt.file_extension,
  }
}

export function startAttempt(attempt) {
  return messageBase(attempt, 'start')
}

export function appendAttemptChunk(attempt, contentBase64) {
  if (!Number.isInteger(attempt.next_sequence) || attempt.next_sequence < 0 || attempt.in_flight) throw new Error('invalid chunk sequence')
  attempt.in_flight = true
  return { ...messageBase(attempt, 'chunk'), content_base64: contentBase64 }
}

export function markChunkAcknowledged(attempt) {
  if (!Number.isInteger(attempt.next_sequence)) throw new Error('invalid chunk sequence')
  attempt.next_sequence += 1
  attempt.in_flight = false
  return attempt.next_sequence
}

export function completeAttempt(attempt) {
  if (!/^[a-f0-9]{64}$/.test(attempt.content_sha256 || '')) throw new Error('invalid content digest')
  return {
    ...messageBase(attempt, 'complete'), content_sha256: attempt.content_sha256,
    inspection_text_base64: attempt.inspection_text_base64,
    inspection_text_sha256: attempt.inspection_text_sha256,
  }
}

export function abortAttempt(attempt) {
  return messageBase(attempt, 'abort')
}

export function * chunksFor(bytes) {
  for (let offset = 0; offset < bytes.length; offset += CHUNK_BYTES) {
    yield bytes.slice(offset, Math.min(offset + CHUNK_BYTES, bytes.length))
  }
}

export async function * fileChunks(file) {
  for (let offset = 0; offset < file.size; offset += CHUNK_BYTES) {
    yield new Uint8Array(await file.slice(offset, Math.min(offset + CHUNK_BYTES, file.size)).arrayBuffer())
  }
}

export function base64Encode(bytes) {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return btoa(binary)
}

export function base64Decode(value) {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
  return bytes
}
