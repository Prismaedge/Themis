const copy = (value) => value === undefined ? undefined : structuredClone(value)

export function createSessionRules() {
  let rules = new Map()
  const sorted = () => [...rules.values()].sort((left, right) => left.id - right.id)
  return {
    async getSessionRules() {
      return copy(sorted())
    },
    async updateSessionRules(update = {}) {
      const next = new Map(rules)
      for (const id of update.removeRuleIds || []) next.delete(id)
      const added = new Set()
      for (const rule of update.addRules || []) {
        if (!Number.isInteger(rule?.id) || added.has(rule.id) || next.has(rule.id)) throw new Error(`Duplicate session rule ID: ${rule?.id}`)
        next.set(rule.id, copy(rule))
        added.add(rule.id)
      }
      rules = next
    },
    seed(values) {
      rules = new Map(values.map((rule) => [rule.id, copy(rule)]))
    },
    dump() {
      return copy(sorted())
    },
  }
}
