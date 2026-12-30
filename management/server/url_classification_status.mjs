import { urlClassificationEndpointAllowlistSize } from './url_candidates.mjs'

const states = ['pending', 'fetching', 'analyzing', 'suggested', 'abstained', 'failed', 'cancelled', 'approved', 'rejected']

function modelStatus(env) {
  const model = String(env.THEMIS_URL_CLASSIFICATION_MODEL || '')
  const token = String(env.THEMIS_URL_CLASSIFICATION_MODEL_TOKEN || '')
  try {
    const endpoint = new URL(env.THEMIS_URL_CLASSIFICATION_MODEL_URL)
    const loopback = ['localhost', '127.0.0.1', '::1'].includes(endpoint.hostname)
    const transport = !endpoint.username && !endpoint.password
      && (endpoint.protocol === 'https:' || (endpoint.protocol === 'http:' && loopback))
    const configured = transport && token.length >= 16 && token.length <= 256 && Boolean(model)
    return {
      configured,
      model_version: configured ? model : '',
      endpoint_protocol: configured ? endpoint.protocol.replace(':', '') : '',
    }
  } catch {
    return { configured: false, model_version: '', endpoint_protocol: '' }
  }
}

function jobStatus(broker) {
  const summary = broker?.summary?.() || {}
  const jobs = {}
  for (const state of states) jobs[state] = Number.isInteger(summary[state]) ? summary[state] : 0
  for (const [field, fallback] of [['active', 0], ['queued', 0], ['workers', 2], ['max_pending', 1000]]) {
    jobs[field] = Number.isInteger(summary[field]) ? summary[field] : fallback
  }
  jobs.last_error_class = typeof summary.last_error_class === 'string' ? summary.last_error_class.slice(0, 64) : ''
  return jobs
}

export function buildURLClassificationStatus({ env = process.env, broker, evidence } = {}) {
  return {
    collection: {
      enabled: env.THEMIS_URL_CLASSIFICATION_ENABLED === '1',
      allowlisted_endpoints: urlClassificationEndpointAllowlistSize(env),
    },
    worker: { enabled: env.THEMIS_URL_CLASSIFICATION_FETCH_ENABLED === '1' },
    evidence: {
      enabled: evidence?.enabled === true,
      status: ['disabled', 'ready', 'unavailable'].includes(evidence?.status) ? evidence.status : 'unavailable',
    },
    model: modelStatus(env),
    jobs: jobStatus(broker),
  }
}
