import { normalizeEvidenceHTMLLimit } from './url_evidence_limits.mjs'

const defaultSettings = {
  relay_enabled: false,
  provider_url: 'https://url-verdict:8790',
  cache_days: 30,
  allow_stale: true,
  evidence_max_html_bytes: 1048576,
}

function failure(message, statusCode = 503) {
  const error = new Error(message)
  error.statusCode = statusCode
  return error
}

function safeURL(value, label) {
  if (typeof value !== 'string' || value.length > 2048) throw failure(`invalid ${label}`, 400)
  const parsed = new URL(value)
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || !parsed.hostname) throw failure(`invalid ${label}`, 400)
  return parsed
}

function validateProviderURL(value) {
  const parsed = safeURL(value, 'provider URL')
  const loopback = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1'
  if (parsed.protocol !== 'https:' && !loopback) throw failure('provider requires HTTPS outside loopback', 400)
  return parsed.origin
}

export function getURLVerdictSettings(store) {
  const current = store.url_verdict_settings || {}
  return {
    relay_enabled: current.relay_enabled === true,
    provider_url: current.provider_url || defaultSettings.provider_url,
    cache_days: current.cache_days || defaultSettings.cache_days,
    allow_stale: current.allow_stale !== false,
    evidence_max_html_bytes: normalizeEvidenceHTMLLimit(current.evidence_max_html_bytes),
    updated_at: current.updated_at || '',
  }
}

export function updateURLVerdictSettings(store, patch) {
  if (!patch || typeof patch !== 'object') throw failure('invalid URL verdict settings', 400)
  const current = getURLVerdictSettings(store)
  for (const key of ['relay_enabled', 'allow_stale']) {
    if (patch[key] !== undefined && typeof patch[key] !== 'boolean') throw failure(`${key} must be boolean`, 400)
  }
  if (patch.cache_days !== undefined && (!Number.isInteger(patch.cache_days) || patch.cache_days < 1 || patch.cache_days > 30)) throw failure('cache_days must be an integer from 1 to 30', 400)
  store.url_verdict_settings = {
    ...current,
    ...patch,
    provider_url: patch.provider_url !== undefined ? validateProviderURL(patch.provider_url) : current.provider_url,
    evidence_max_html_bytes: patch.evidence_max_html_bytes !== undefined ? normalizeEvidenceHTMLLimit(patch.evidence_max_html_bytes) : current.evidence_max_html_bytes,
    updated_at: new Date().toISOString(),
  }
  return getURLVerdictSettings(store)
}

function validateVerdict(value, now = Date.now()) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw failure('provider returned an invalid verdict')
  if (typeof value.provider !== 'string' || !value.provider.trim() || value.provider.length > 128 || typeof value.provider_version !== 'string' || !value.provider_version || value.provider_version.length > 64) throw failure('provider returned invalid identity metadata')
  if (!Array.isArray(value.categories) || value.categories.length > 16 || value.categories.some((category) => typeof category !== 'string' || !category.trim() || category.length > 64 || /[\x00\r\n]/.test(category))) throw failure('provider returned invalid categories')
  if (typeof value.confidence !== 'number' || value.confidence < 0 || value.confidence > 1) throw failure('provider returned invalid confidence')
  const expiry = Date.parse(value.expires_at)
  if (!Number.isFinite(expiry) || expiry <= now || expiry > now + 86400000) throw failure('provider returned invalid expiry')
  if (value.stale !== undefined && typeof value.stale !== 'boolean') throw failure('provider returned invalid stale metadata')
  return {
    provider: value.provider.trim(), provider_version: value.provider_version,
    categories: [...new Set(value.categories.map((category) => category.trim().toLowerCase()))],
    confidence: value.confidence, expires_at: new Date(expiry).toISOString(),
    ...(value.stale === true ? { stale: true } : {}),
  }
}

async function providerRequest(settings, { path, method = 'GET', input, maximum = 262144, timeout = 5000 }, env = process.env, fetcher = fetch) {
  const base = validateProviderURL(settings.provider_url)
  const token = env.THEMIS_URL_VERDICT_TOKEN || ''
  if (token.length < 16 || token.length > 256) throw failure('THEMIS_URL_VERDICT_TOKEN is not configured')
  let response
  try {
    response = await fetcher(`${base}${path}`, {
      method, redirect: 'error', signal: AbortSignal.timeout(timeout),
      headers: { Accept: 'application/json', Authorization: `Bearer ${token}`, ...(input !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: input === undefined ? undefined : JSON.stringify(input),
    })
  } catch {
    throw failure('URL verdict provider is unavailable')
  }
  const text = await response.text()
  if (text.length > maximum) throw failure('provider response exceeded its size limit')
  if (response.status < 200 || response.status >= 300) throw failure(`provider returned HTTP ${response.status}`)
  try { return JSON.parse(text) } catch { throw failure('provider returned invalid JSON') }
}

export async function lookupURLVerdict(store, input, env = process.env, fetcher = fetch) {
  const settings = getURLVerdictSettings(store)
  if (!settings.relay_enabled) throw failure('URL verdict relay is disabled')
  safeURL(input?.url, 'destination URL')
  return validateVerdict(await providerRequest(settings, { path: '/v1/verdict', method: 'POST', input: { url: input.url }, maximum: 65536 }, env, fetcher))
}

export async function publishReviewedVerdicts(store, snapshot, env = process.env, fetcher = fetch) {
  const settings = getURLVerdictSettings(store)
  if (!settings.relay_enabled) throw failure('URL verdict relay is disabled')
  const result = await providerRequest(settings, { path: '/v1/reviewed', method: 'PUT', input: snapshot, maximum: 4096, timeout: 30000 }, env, fetcher)
  if (!Number.isInteger(result.revision) || result.revision !== snapshot.revision || !Number.isInteger(result.entry_count) || typeof result.provider_version !== 'string') throw failure('provider returned an invalid reviewed publication result')
  return result
}

export async function providerStatus(store, env = process.env, fetcher = fetch) {
  return providerRequest(getURLVerdictSettings(store), { path: '/v1/status' }, env, fetcher)
}

function validateFeed(feed, checksumRequired) {
  safeURL(feed?.url, 'feed URL')
  if (!Number.isInteger(feed.interval_hours) || feed.interval_hours < 1 || feed.interval_hours > 720) throw failure('feed interval must be 1–720 hours', 400)
  if (checksumRequired) {
    if (feed.checksum_url) safeURL(feed.checksum_url, 'checksum URL')
    if (!feed.checksum_url && !feed.expected_sha256) throw failure('checksum URL or pinned SHA-256 is required', 400)
    if (feed.expected_sha256 && !/^[a-fA-F0-9]{64}$/.test(feed.expected_sha256)) throw failure('invalid pinned SHA-256', 400)
  } else if (feed.checksum_url || feed.expected_sha256) throw failure('checksum fields are not supported for UT1', 400)
}

export function validateProviderConfig(config) {
  if (!config || typeof config !== 'object' || typeof config.update_enabled !== 'boolean') throw failure('invalid provider configuration', 400)
  for (const key of ['ut1', 'phishing_domains', 'phishing_links']) {
    if (!config[key] || typeof config[key].enabled !== 'boolean') throw failure(`invalid ${key} configuration`, 400)
  }
  validateFeed(config.ut1, false)
  validateFeed(config.phishing_domains, true)
  validateFeed(config.phishing_links, true)
  return config
}

export async function getProviderConfig(store, env = process.env, fetcher = fetch) {
  return validateProviderConfig(await providerRequest(getURLVerdictSettings(store), { path: '/v1/config' }, env, fetcher))
}

export async function updateProviderConfig(store, config, env = process.env, fetcher = fetch) {
  validateProviderConfig(config)
  return providerRequest(getURLVerdictSettings(store), { path: '/v1/config', method: 'PUT', input: config }, env, fetcher)
}
