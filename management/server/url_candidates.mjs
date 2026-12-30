import { randomUUID } from 'node:crypto'
import { parse as parseDomain } from 'tldts'
import { normalizePublicLabelHost } from './url_label_enrichment_state.mjs'

function endpointAllowlist(env) {
  const values = String(env.THEMIS_URL_CLASSIFICATION_ENDPOINT_IDS || '')
    .split(',').map((item) => item.trim()).filter(Boolean)
  const unique = [...new Set(values)]
  if (!unique.length || unique.length > 32 || unique.some((id) => !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(id))) return []
  return unique
}

export function urlClassificationEndpointAllowed(endpointID, env = process.env) {
  return endpointAllowlist(env).includes(endpointID)
}

export function urlClassificationEndpointAllowlistSize(env = process.env) {
  return endpointAllowlist(env).length
}

function withinRateLimits(state, endpointID, at) {
  const minute = at.slice(0, 16)
  const hour = at.slice(0, 13)
  const rate = state.rate ||= { minute: '', minute_count: 0, endpoints: {} }
  if (rate.minute !== minute) { rate.minute = minute; rate.minute_count = 0 }
  if (rate.minute_count >= 300) return false
  let endpoint = rate.endpoints[endpointID]
  if (!endpoint) {
    if (Object.keys(rate.endpoints).length >= 1000) return false
    endpoint = rate.endpoints[endpointID] = { hour, count: 0 }
  }
  if (endpoint.hour !== hour) { endpoint.hour = hour; endpoint.count = 0 }
  if (endpoint.count >= 60) return false
  rate.minute_count += 1
  endpoint.count += 1
  return true
}

export function recordUnknownCandidate(store, input, now = () => new Date().toISOString()) {
  let parsed
  try { parsed = new URL(input.url) } catch { return { candidate: null, changed: false } }
  if (parsed.username || parsed.password || !['http:', 'https:'].includes(parsed.protocol) || !input.endpointID) return { candidate: null, changed: false }
  const host = normalizePublicLabelHost(parsed.hostname)
  if (!host) return { candidate: null, changed: false }
  const at = now()
  const state = store.url_classification_candidates ||= { revision: 0, entries: [], associations: {} }
  if (!withinRateLimits(state, input.endpointID, at)) return { candidate: null, changed: false }
  let entry = state.entries.find((item) => item.host === host && !['resolved', 'expired'].includes(item.state))
  if (!entry) {
    if (state.entries.filter((item) => !['resolved', 'expired'].includes(item.state)).length >= 10000) return { candidate: null, changed: false }
    entry = {
      candidate_id: `urc-${randomUUID()}`, host, registrable_domain: parseDomain(host).domain || host,
      state: 'pending', first_seen_at: at, last_seen_at: at, last_verified_unknown_at: at,
      occurrence_count: 0, endpoint_count: 0, provider_version: '', attempts: 0, analysis_revision: 0, last_error_class: '',
    }
    state.entries.push(entry)
  }
  const associations = state.associations[entry.candidate_id] ||= []
  if (!associations.includes(input.endpointID) && associations.length < 32) associations.push(input.endpointID)
  entry.endpoint_count = associations.length
  entry.occurrence_count += 1
  entry.last_seen_at = at
  entry.last_verified_unknown_at = at
  entry.provider_version = String(input.providerVersion || '').slice(0, 64)
  state.revision += 1
  return { candidate: structuredClone(entry), changed: true }
}

export function listURLCandidates(store) {
  const state = store.url_classification_candidates || { revision: 0, entries: [] }
  return { revision: state.revision, entries: structuredClone(state.entries.slice(-500).reverse()) }
}
