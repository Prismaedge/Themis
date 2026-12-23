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
