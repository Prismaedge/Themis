export async function discardStaleAttempts(storage) {
  const items = await storage.get(null)
  const keys = Object.keys(items).filter((key) => key.startsWith('browserAttempt:'))
  if (keys.length) await storage.remove(keys)
  return keys.length
}
