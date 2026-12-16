const endpointPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
const engines = new Set(['presidio', 'ai_guardrail'])

export function defaultSemanticAnalysisSettings() {
  return {
    enabled: false, endpoint_ids: [], content_mode: 'redacted', max_text_bytes: 262144,
    retention_seconds: 3600, engines: ['presidio', 'ai_guardrail'], updated_at: '',
  }
}

export function getSemanticAnalysisSettings(store) {
  const defaults = defaultSemanticAnalysisSettings()
  const current = store.semantic_analysis_settings || {}
  return {
    ...defaults, ...current,
    endpoint_ids: Array.isArray(current.endpoint_ids) ? [...current.endpoint_ids] : defaults.endpoint_ids,
    engines: Array.isArray(current.engines) ? [...current.engines] : defaults.engines,
  }
}

function validate(settings) {
  if (typeof settings.enabled !== 'boolean') throw new Error('enabled must be boolean')
  if (settings.content_mode !== 'redacted') throw new Error('only redacted semantic analysis is supported')
  if (!Number.isInteger(settings.max_text_bytes) || settings.max_text_bytes < 1024 || settings.max_text_bytes > 262144) throw new Error('invalid semantic text limit')
  if (!Number.isInteger(settings.retention_seconds) || settings.retention_seconds < 0 || settings.retention_seconds > 3600) throw new Error('invalid semantic retention')
  if (!Array.isArray(settings.endpoint_ids) || settings.endpoint_ids.length > 64 || new Set(settings.endpoint_ids).size !== settings.endpoint_ids.length || settings.endpoint_ids.some((id) => !endpointPattern.test(id))) throw new Error('invalid semantic endpoint scope')
  if (!Array.isArray(settings.engines) || !settings.engines.length || settings.engines.length > 2 || new Set(settings.engines).size !== settings.engines.length || settings.engines.some((engine) => !engines.has(engine))) throw new Error('invalid semantic analyzers')
}

export function updateSemanticAnalysisSettings(store, patch) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('invalid semantic analysis settings')
  const allowed = new Set(['enabled', 'endpoint_ids', 'content_mode', 'max_text_bytes', 'retention_seconds', 'engines'])
  for (const key of Object.keys(patch)) if (!allowed.has(key)) throw new Error(`unsupported semantic analysis setting: ${key}`)
  const settings = { ...getSemanticAnalysisSettings(store), ...patch, updated_at: new Date().toISOString() }
  validate(settings)
  store.semantic_analysis_settings = settings
  return settings
}
