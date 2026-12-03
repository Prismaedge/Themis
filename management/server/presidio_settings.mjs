const modes = new Set(['balanced', 'strict', 'suppress'])
const entityName = /^[A-Z][A-Z0-9_]{0,63}$/

export function defaultPresidioSettings() {
  return { contextual_mode: 'balanced', person_mode: 'balanced', minimum_score: 0, entities: {}, updated_at: '' }
}

export function getPresidioSettings(store) {
  const defaults = defaultPresidioSettings()
  const current = store.presidio_settings || {}
  return { ...defaults, ...current, entities: { ...defaults.entities, ...(current.entities || {}) } }
}

function score(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) throw new Error(`${name} must be a number between 0 and 1`)
}

function validate(settings) {
  for (const key of ['contextual_mode', 'person_mode']) {
    if (typeof settings[key] !== 'string' || !modes.has(settings[key])) throw new Error(`${key} must be balanced, strict, or suppress`)
  }
  score(settings.minimum_score, 'minimum_score')
  if (!settings.entities || typeof settings.entities !== 'object' || Array.isArray(settings.entities)) throw new Error('entities must be an object')
  if (Object.keys(settings.entities).length > 256) throw new Error('too many entity overrides')
  for (const [name, entity] of Object.entries(settings.entities)) {
    if (!entityName.test(name)) throw new Error(`invalid entity name: ${name}`)
    if (!entity || typeof entity !== 'object' || Array.isArray(entity)) throw new Error(`${name} settings must be an object`)
    for (const key of Object.keys(entity)) if (!['mode', 'minimum_score'].includes(key)) throw new Error(`unsupported ${name} setting: ${key}`)
    if (entity.mode !== undefined && (typeof entity.mode !== 'string' || !modes.has(entity.mode))) throw new Error(`${name} mode must be balanced, strict, or suppress`)
    if (entity.minimum_score !== undefined) score(entity.minimum_score, `${name} minimum_score`)
  }
}

export async function updatePresidioSettings(store, patch, { endpoint, token }) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('settings must be an object')
  const allowed = new Set(['contextual_mode', 'person_mode', 'minimum_score', 'entities'])
  for (const key of Object.keys(patch)) if (!allowed.has(key)) throw new Error(`unsupported Presidio setting: ${key}`)
  const settings = { ...getPresidioSettings(store), ...patch }
  validate(settings)
  if (!endpoint) throw new Error('Firewall configuration endpoint is unavailable')
  const response = await fetch(endpoint, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ contextual_mode: settings.contextual_mode, person_mode: settings.person_mode, minimum_score: settings.minimum_score, entities: settings.entities }),
    signal: AbortSignal.timeout(5000),
  })
  const responseText = await response.text()
  if (!response.ok) throw new Error(`Firewall rejected Presidio settings (${response.status}): ${responseText.slice(0, 300)}`)
  const applied = JSON.parse(responseText)
  validate(applied)
  store.presidio_settings = { ...applied, updated_at: new Date().toISOString() }
  return store.presidio_settings
}
