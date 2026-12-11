import { existsSync, readFileSync } from 'node:fs'

const local = new URL('./presidio-entities.json', import.meta.url)
const shared = new URL('../../agent/themis/presidio-entities.json', import.meta.url)
const source = existsSync(local) ? local : shared
export const presidioCatalog = JSON.parse(readFileSync(source, 'utf8'))

if (!Array.isArray(presidioCatalog) || !presidioCatalog.length || new Set(presidioCatalog.map((entity) => entity.name)).size !== presidioCatalog.length) {
  throw new Error('Invalid Presidio entity catalogue')
}
const defaults = new Map(presidioCatalog.map((entity) => [entity.name, entity.default_mode]))
export function defaultEntityMode(name) {
  return defaults.get(name) || 'strict'
}
