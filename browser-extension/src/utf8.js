export function utf8ByteLength(text) {
  return new TextEncoder().encode(String(text || '')).length
}

export function truncateUtf8(text, maximumBytes) {
  const value = String(text || '')
  if (!Number.isInteger(maximumBytes) || maximumBytes < 0) throw new Error('invalid UTF-8 byte limit')
  if (utf8ByteLength(value) <= maximumBytes) return value
  let low = 0
  let high = value.length
  while (low < high) {
    const middle = Math.ceil((low + high) / 2)
    if (utf8ByteLength(value.slice(0, middle)) <= maximumBytes) low = middle
    else high = middle - 1
  }
  let result = value.slice(0, low)
  if (result && /[\uD800-\uDBFF]$/.test(result)) result = result.slice(0, -1)
  return result
}
