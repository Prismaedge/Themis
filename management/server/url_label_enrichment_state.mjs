import { isIP } from 'node:net'
import { domainToASCII } from 'node:url'

export const labelStates = new Set(['pending', 'classified', 'unknown', 'unavailable', 'not_applicable'])
const safeError = (value) => String(value || '').replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, 64)

export function normalizePublicLabelHost(value) {
  const raw = String(value || '').trim().toLowerCase().replace(/\.$/, '')
  if (!raw || raw.length > 253 || /[\/\\@?#\s\x00]/.test(raw)) return ''
  const host = domainToASCII(raw)
  if (!host || host.length > 253 || isIP(host) || !host.includes('.') || /(?:^|\.)(?:local|internal|home|lan)$/.test(host)) return ''
  if (host.split('.').some((label) => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-'))) return ''
  return host
}

export function eligibleLabelHost(event) {
  if (event?.decision?.coverage?.mediated !== true || event?.decision?.destination_categories?.length) return ''
  if (event?.url_label && event.url_label.status !== 'pending') return ''
  return normalizePublicLabelHost(event?.decision?.host)
}

export function pendingLabel(event, at) {
  if (event.url_label?.status === 'pending') return event
  return {
    ...event,
    url_label: {
      schema_version: 'themis.url_label_enrichment.v1', status: 'pending', categories: [], provider: '', provider_version: '',
      source: 'management_async_enrichment', requested_at: at, observed_at: '', completed_at: '', attempts: 0, error_class: '',
    },
  }
}

export function completeLabel(event, verdict, at) {
  const categories = [...new Set(verdict.categories || [])]
  return {
    ...event,
    url_label: {
      ...event.url_label,
      schema_version: 'themis.url_label_enrichment.v1', source: 'management_async_enrichment',
      status: categories.length === 1 && categories[0] === 'unknown' ? 'unknown' : 'classified',
      categories, provider: verdict.provider, provider_version: verdict.provider_version,
      requested_at: event.url_label?.requested_at || at, observed_at: verdict.observed_at || at,
      completed_at: at, attempts: event.url_label?.attempts || 0, error_class: '',
      ...(verdict.expires_at ? { expires_at: verdict.expires_at } : {}),
    },
  }
}

export function failedLabel(event, errorClass, at) {
  return {
    ...event,
    url_label: {
      ...event.url_label, schema_version: 'themis.url_label_enrichment.v1', source: 'management_async_enrichment',
      status: 'unavailable', categories: event.url_label?.categories || [], requested_at: event.url_label?.requested_at || at,
      observed_at: event.url_label?.observed_at || '', completed_at: at, attempts: event.url_label?.attempts || 0,
      error_class: safeError(errorClass),
    },
  }
}

export function notApplicableLabel(event, errorClass, at) {
  return {
    ...event,
    url_label: {
      ...event.url_label, schema_version: 'themis.url_label_enrichment.v1', source: 'management_async_enrichment',
      status: 'not_applicable', categories: [], requested_at: event.url_label?.requested_at || at,
      observed_at: '', completed_at: at, attempts: event.url_label?.attempts || 0, error_class: safeError(errorClass),
    },
  }
}
