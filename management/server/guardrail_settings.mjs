const fields = ['temperature', 'seed', 'num_predict', 'num_context', 'threads', 'timeout_seconds', 'keep_alive_seconds', 'max_runes', 'finding_confidence', 'thinking']

export function defaultGuardrailSettings() {
  return { temperature: 0, seed: 42, num_predict: 192, num_context: 4096, threads: 16, timeout_seconds: 300, keep_alive_seconds: 3600, max_runes: 6000, finding_confidence: 0.6, thinking: false, updated_at: '' }
}

export function getGuardrailSettings(store) {
  return { ...defaultGuardrailSettings(), ...(store.guardrail_settings || {}) }
}

function numberInRange(value, minimum, maximum, name, integer = false) {
  if (typeof value !== 'number' || !Number.isFinite(value) || (integer && !Number.isInteger(value)) || value < minimum || value > maximum) {
    throw new Error(`${name} must be ${integer ? 'an integer ' : 'a number '}between ${minimum} and ${maximum}`)
  }
}

export function validateGuardrailSettings(settings) {
  numberInRange(settings.temperature, 0, 1, 'temperature')
  numberInRange(settings.seed, 0, 2147483647, 'seed', true)
  numberInRange(settings.num_predict, 64, 512, 'num_predict', true)
  numberInRange(settings.num_context, 1024, 8192, 'num_context', true)
  numberInRange(settings.threads, 1, 16, 'threads', true)
  numberInRange(settings.timeout_seconds, 30, 300, 'timeout_seconds', true)
  numberInRange(settings.keep_alive_seconds, 60, 86400, 'keep_alive_seconds', true)
  numberInRange(settings.max_runes, 500, 6000, 'max_runes', true)
  numberInRange(settings.finding_confidence, 0.35, 0.95, 'finding_confidence')
  if (typeof settings.thinking !== 'boolean') throw new Error('thinking must be a boolean')
}

export async function updateGuardrailSettings(store, patch, { endpoint, token }) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('settings must be an object')
  for (const key of Object.keys(patch)) if (!fields.includes(key)) throw new Error(`unsupported Guardrail setting: ${key}`)
  const settings = { ...getGuardrailSettings(store), ...patch }
  validateGuardrailSettings(settings)
  if (!endpoint) throw new Error('Guardrail configuration endpoint is unavailable')
  const body = Object.fromEntries(fields.map((key) => [key, settings[key]]))
  const response = await fetch(endpoint, {
    method: 'PUT', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(5000),
  })
  const responseText = await response.text()
  if (!response.ok) throw new Error(`Guardrail rejected model settings (${response.status}): ${responseText.slice(0, 300)}`)
  const applied = JSON.parse(responseText)
  validateGuardrailSettings(applied)
  store.guardrail_settings = { ...applied, updated_at: new Date().toISOString() }
  return store.guardrail_settings
}
