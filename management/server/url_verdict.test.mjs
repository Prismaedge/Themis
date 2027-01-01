import test from 'node:test'
import assert from 'node:assert/strict'
import { getProviderConfig, getURLVerdictSettings, lookupURLVerdict, providerStatus, publishReviewedVerdicts, updateProviderConfig, updateURLVerdictSettings } from './url_verdict.mjs'

const env = { THEMIS_URL_VERDICT_TOKEN: 'test-provider-token' }
const verdict = () => ({ provider: 'themis-open-verdict', provider_version: 'v1', categories: ['Gambling'], confidence: 0, expires_at: new Date(Date.now() + 900000).toISOString() })

function config() {
  return {
    update_enabled: false,
    ut1: { enabled: true, url: 'https://feeds.example/ut1.tar.gz', interval_hours: 24 },
    phishing_domains: { enabled: true, url: 'https://feeds.example/domains.txt', checksum_url: 'https://feeds.example/domains.sha256', interval_hours: 6 },
    phishing_links: { enabled: true, url: 'https://feeds.example/links.txt', checksum_url: 'https://feeds.example/links.sha256', interval_hours: 6 },
  }
}

test('URL verdict settings default to safe relay, cache, and evidence limits', () => {
  const store = {}
  const initial = getURLVerdictSettings(store)
  assert.equal(initial.relay_enabled, false)
  assert.equal(initial.cache_days, 30)
  assert.equal(initial.evidence_max_html_bytes, 1048576)
  const updated = updateURLVerdictSettings(store, { relay_enabled: true, cache_days: 7, allow_stale: false, evidence_max_html_bytes: 2097152 })
  assert.equal(updated.cache_days, 7)
  assert.equal(updated.allow_stale, false)
  assert.equal(updated.evidence_max_html_bytes, 2097152)
  assert.throws(() => updateURLVerdictSettings(store, { cache_days: 31 }), /1 to 30/)
  assert.throws(() => updateURLVerdictSettings(store, { provider_url: 'http://example.com' }), /HTTPS/)
  const before = JSON.stringify(store)
  assert.throws(() => updateURLVerdictSettings(store, { evidence_max_html_bytes: 2097153 }), /evidence_max_html_bytes/)
  assert.equal(JSON.stringify(store), before)
})

test('SIC relay calls the trusted provider and does not persist destination URLs', async () => {
  const store = { url_verdict_settings: { relay_enabled: true, provider_url: 'http://127.0.0.1:8790', cache_days: 30, allow_stale: true } }
  const calls = []
  const fetcher = async (url, options) => {
    calls.push({ url, options })
    return { status: 200, text: async () => JSON.stringify(verdict()) }
  }
  const result = await lookupURLVerdict(store, { url: 'https://gambling.example/' }, env, fetcher)
  assert.deepEqual(result.categories, ['gambling'])
  assert.equal(calls[0].url, 'http://127.0.0.1:8790/v1/verdict')
  assert.equal(calls[0].options.headers.Authorization, 'Bearer test-provider-token')
  assert.equal(JSON.stringify(store).includes('gambling.example'), false)
  await lookupURLVerdict(store, { url: 'https://gambling.example/' }, { THEMIS_URL_VERDICT_TOKEN: '' }, fetcher).then(() => assert.fail('missing token accepted')).catch((error) => assert.match(error.message, /not configured/))
})

test('relay rejects disabled state and invalid provider verdicts', async () => {
  const store = {}
  await assert.rejects(() => lookupURLVerdict(store, { url: 'https://example.com/' }, env, fetch), /disabled/)
  store.url_verdict_settings = { relay_enabled: true, provider_url: 'http://127.0.0.1:8790' }
  const expired = verdict()
  expired.expires_at = new Date(Date.now() - 1000).toISOString()
  const fetcher = async () => ({ status: 200, text: async () => JSON.stringify(expired) })
  await assert.rejects(() => lookupURLVerdict(store, { url: 'https://example.com/' }, env, fetcher), /expiry/)
})

test('provider status and configuration use authenticated control endpoints', async () => {
  const store = { url_verdict_settings: { provider_url: 'http://127.0.0.1:8790' } }
  const calls = []
  const fetcher = async (url, options) => {
    calls.push({ url, options })
    const payload = url.endsWith('/status') ? { sources: [] } : config()
    return { status: 200, text: async () => JSON.stringify(payload) }
  }
  assert.deepEqual(await providerStatus(store, env, fetcher), { sources: [] })
  assert.equal((await getProviderConfig(store, env, fetcher)).ut1.interval_hours, 24)
  const updated = config()
  updated.update_enabled = true
  await updateProviderConfig(store, updated, env, fetcher)
  assert.equal(calls[1].url, 'http://127.0.0.1:8790/v1/config')
  assert.equal(calls[2].options.method, 'PUT')
  assert.equal(calls[2].options.headers.Authorization, 'Bearer test-provider-token')
  updated.ut1.interval_hours = 0
  await assert.rejects(() => updateProviderConfig(store, updated, env, fetcher), /interval/)
})


test('reviewed publication uses authenticated provider control and validates revision', async () => {
  const store = { url_verdict_settings: { relay_enabled: true, provider_url: 'http://127.0.0.1:8790' } }
  const snapshot = { revision: 1, entries: [{ host: 'bet.hkjc.com', categories: ['gambling'] }] }
  const calls = []
  const fetcher = async (url, options) => {
    calls.push({ url, options })
    return { status: 200, text: async () => JSON.stringify({ revision: 1, entry_count: 1, provider_version: 'v1' }) }
  }
  const result = await publishReviewedVerdicts(store, snapshot, env, fetcher)
  assert.equal(result.revision, 1)
  assert.equal(calls[0].url, 'http://127.0.0.1:8790/v1/reviewed')
  assert.equal(calls[0].options.method, 'PUT')
  assert.equal(calls[0].options.headers.Authorization, 'Bearer test-provider-token')
  assert.deepEqual(JSON.parse(calls[0].options.body), snapshot)
  const mismatch = async () => ({ status: 200, text: async () => JSON.stringify({ revision: 2, entry_count: 1, provider_version: 'v2' }) })
  await assert.rejects(() => publishReviewedVerdicts(store, snapshot, env, mismatch), /invalid reviewed publication result/)
})

test('reviewed publication allows provider busy work beyond the lookup timeout', async (t) => {
  const timeouts = []
  t.mock.method(AbortSignal, 'timeout', (milliseconds) => { timeouts.push(milliseconds); return new AbortController().signal })
  const store = { url_verdict_settings: { relay_enabled: true, provider_url: 'http://127.0.0.1:8790' } }
  const snapshot = { revision: 11, entries: [{ host: 'www.workbuddy.ai', categories: ['ai_tools'] }] }
  const fetcher = async () => ({ status: 200, text: async () => JSON.stringify({ revision: 11, entry_count: 1, provider_version: 'v1' }) })
  await publishReviewedVerdicts(store, snapshot, env, fetcher)
  assert.deepEqual(timeouts, [30000])
})
