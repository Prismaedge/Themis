const gateRuleID = 2000000000
const firstExceptionRuleID = 1900000000
const maxExceptionRuleID = 1999999999
const safeSearchRuleIDs = [2000000100, 2000000101, 2000000102]

function safeSearchRules() {
  const definitions = [
    { id: safeSearchRuleIDs[0], domains: ['google.com', 'google.co.uk', 'google.ca', 'google.com.au', 'google.de', 'google.fr', 'google.co.jp', 'google.com.hk'], key: 'safe', value: 'active' },
    { id: safeSearchRuleIDs[1], domains: ['bing.com'], key: 'adlt', value: 'strict' },
    { id: safeSearchRuleIDs[2], domains: ['duckduckgo.com'], key: 'kp', value: '1' },
  ]
  return definitions.map((definition) => ({
    id: definition.id, priority: 2,
    action: { type: 'redirect', redirect: { transform: { queryTransform: { addOrReplaceParams: [{ key: definition.key, value: definition.value }] } } } },
    condition: { requestDomains: definition.domains, requestMethods: ['get'], resourceTypes: ['main_frame'] },
  }))
}

export function normalizeNavigationURL(value) {
  const text = String(value || '')
  if (!text || text.length > 2048) throw new Error('invalid navigation URL')
  const parsed = new URL(text)
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || !parsed.hostname) throw new Error('invalid navigation URL')
  parsed.hash = ''
  return parsed.toString()
}

function regexExact(value) {
  return `^${value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`
}

function navigationKey(tabID, url) {
  return `${tabID}\n${url}`
}

export function createNavigationController(native, browser = chrome, version = browser.runtime.getManifest().version) {
  if (!browser.webNavigation?.onBeforeNavigate || !browser.declarativeNetRequest?.updateDynamicRules || !browser.declarativeNetRequest?.updateSessionRules) {
    return {
      configure: async () => ({ enabled: false, failure_mode: 'fail_closed', reason_code: 'navigation_unsupported' }),
      evaluate: async () => ({ status: 'unavailable', reason_code: 'navigation_unsupported', navigation_gate: { enabled: false, failure_mode: 'fail_closed' } }),
      permit: async () => ({ status: 'incomplete', reason_code: 'navigation_unsupported' }),
      settings: async () => ({ secure_browsing: { password_reuse_action: 'off', protected_destinations: [], exclusions: [] }, navigation_gate: { enabled: false, failure_mode: 'fail_closed' }, reason_code: 'navigation_unsupported' }),
      authorizeOverride() {},
    }
  }
  let enabled = false
  let failureMode = 'fail_open'
  let downloadEnabled = false
  let secureBrowsing = { password_reuse_action: 'off', protected_destinations: [], exclusions: [], safe_search: false, search_reputation: false, incognito_mode: 'none' }
  let nextExceptionID = firstExceptionRuleID
  const exceptions = new Map()
  const pendingDestinations = new Map()
  const attempts = new Map()
  const authorizations = new Map()
  let configuring = Promise.resolve()

  async function syncGateRule() {
    const gateRules = enabled ? [{
      id: gateRuleID,
      priority: 1,
      action: { type: 'redirect', redirect: { extensionPath: '/navigation-gate.html' } },
      condition: { regexFilter: '^https?://.*', resourceTypes: ['main_frame'] },
    }] : []
    const searchRules = secureBrowsing.safe_search ? safeSearchRules() : []
    await browser.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [gateRuleID, ...safeSearchRuleIDs], addRules: [...gateRules, ...searchRules] })
  }

  async function clearExceptions() {
    const ids = [...exceptions.values()]
    exceptions.clear()
    pendingDestinations.clear()
    authorizations.clear()
    attempts.clear()
    if (ids.length) await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: ids })
  }

  async function configure() {
    const task = async () => {
      const cached = await browser.storage.local.get('navigationGate').catch(() => ({}))
      if (typeof cached.navigationGate?.enabled === 'boolean') {
        enabled = cached.navigationGate.enabled
        failureMode = cached.navigationGate.failure_mode === 'fail_closed' ? 'fail_closed' : 'fail_open'
        downloadEnabled = cached.navigationGate.download_enabled === true
      }
      if (cached.secureBrowsing && typeof cached.secureBrowsing.password_reuse_action === 'string') secureBrowsing = cached.secureBrowsing
      await syncGateRule()
      let response
      try {
        response = await native.post({
          schema_version: 1, type: 'config', attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(),
          provider: 'browser', action: 'connect', artifact_kind: 'navigation', extension_version: version,
          extension_id: browser.runtime.id, media_type: '', declared_size: 0,
        }, 5000)
      } catch { response = null }
      if (typeof response?.navigation_gate?.enabled === 'boolean') {
        enabled = response.navigation_gate.enabled
        failureMode = response.navigation_gate.failure_mode === 'fail_closed' ? 'fail_closed' : 'fail_open'
        downloadEnabled = response.navigation_gate.download_enabled === true
      }
      if (response?.secure_browsing && typeof response.secure_browsing.password_reuse_action === 'string') secureBrowsing = response.secure_browsing
      await browser.storage.local.set({ navigationGate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled, updated_at: Date.now() }, secureBrowsing })
      await syncGateRule()
      if (!enabled) await clearExceptions()
      return { enabled, failure_mode: failureMode, secure_browsing: secureBrowsing, navigation_gate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled } }
    }
    configuring = configuring.catch(() => undefined).then(async () => {
      try { return await task() } catch (error) {
        await browser.storage.local.set({ navigationGate: { enabled, failure_mode: failureMode, error: 'rule_update_failed', updated_at: Date.now() } }).catch(() => undefined)
        throw error
      }
    })
    return configuring
  }

  function prune() {
    const now = Date.now()
    for (const [id, attempt] of attempts) if (attempt.expires <= now) attempts.delete(id)
    for (const [id, destination] of pendingDestinations) if (destination.expires <= now) pendingDestinations.delete(id)
    for (const [key, authorization] of authorizations) if (authorization.expires <= now) authorizations.delete(key)
    while (attempts.size > 256) attempts.delete(attempts.keys().next().value)
  }

  async function evaluate(message, sender) {
    const url = normalizeNavigationURL(message.url)
    const capability = ['navigation', 'web_access', 'phishing_protection', 'password_reuse', 'search_reputation', 'file_download'].includes(message.capability) ? message.capability : 'navigation'
    let tabID = sender?.tab?.id
    if (capability === 'file_download' && !Number.isInteger(tabID)) tabID = -1
    if (!Number.isInteger(tabID) || tabID < 0 && capability !== 'file_download') return { status: 'incomplete', reason_code: 'invalid_tab' }
    const attemptID = crypto.randomUUID()
    let response
    try {
      response = await native.post({
        schema_version: 1, type: 'web_policy', attempt_id: attemptID, artifact_id: crypto.randomUUID(),
        provider: 'browser', action: capability === 'password_reuse' ? 'submit' : capability === 'file_download' ? 'download' : 'connect', artifact_kind: 'navigation', extension_version: version,
        extension_id: browser.runtime.id, media_type: capability === 'file_download' ? String(message.media_type || 'application/octet-stream').slice(0, 128) : '',
        declared_size: capability === 'file_download' && Number.isSafeInteger(message.declared_size) ? Math.max(0, message.declared_size) : 0,
        file_extension: capability === 'file_download' ? String(message.file_extension || '').toLowerCase() : '',
        url, capability, reuse_verified: capability === 'password_reuse' && message.reuse_verified === true,
      }, 5000)
    } catch { response = null }
    if (!response || response.status === 'unavailable') {
      response = {
        ...(response || {}), attempt_id: attemptID, navigation_gate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled },
        decision: failureMode === 'fail_closed'
          ? { action: 'block', reason_code: 'reputation_unavailable', override_allowed: false }
          : { action: 'allow', reason_code: 'agent_unavailable_fail_open', override_allowed: false },
      }
    }
    prune()
    const expires = Date.now() + 30000
    attempts.set(attemptID, { tabID, url, expires })
    if (['allow', 'observe'].includes(response?.decision?.action)) authorizations.set(navigationKey(tabID, url), { attemptID, expires })
    return response
  }

  function authorizeOverride(message, response) {
    if (response?.decision?.action !== 'allow') return
    const attempt = attempts.get(message.attempt_id)
    if (!attempt || attempt.expires <= Date.now()) return
    authorizations.set(navigationKey(attempt.tabID, attempt.url), { attemptID: message.attempt_id, expires: attempt.expires })
  }

  async function permit(message, sender) {
    const url = normalizeNavigationURL(message.url)
    const tabID = sender?.tab?.id
    if (!Number.isInteger(tabID) || tabID < 0) return { status: 'incomplete', reason_code: 'invalid_tab' }
    const key = navigationKey(tabID, url)
    const authorization = authorizations.get(key)
    if (!authorization || authorization.expires <= Date.now()) return { status: 'incomplete', reason_code: 'navigation_authorization_required' }
    authorizations.delete(key)
    pendingDestinations.delete(tabID)
    const id = nextExceptionID
    nextExceptionID += 1
    if (nextExceptionID > maxExceptionRuleID) nextExceptionID = firstExceptionRuleID
    if (exceptions.has(key)) {
      await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: [exceptions.get(key)] })
      exceptions.delete(key)
    }
    await browser.declarativeNetRequest.updateSessionRules({ addRules: [{
      id, priority: 100,
      action: { type: 'allow' },
      condition: { regexFilter: regexExact(url), tabIds: [tabID], resourceTypes: ['main_frame'] },
    }] })
    exceptions.set(key, id)
    return { status: 'observed', reason_code: 'navigation_permitted' }
  }

  function captureRedirect(details) {
    if (details.frameId !== 0 || !details.redirectUrl?.startsWith(browser.runtime.getURL('navigation-gate.html'))) return
    try {
      pendingDestinations.set(details.tabId, { url: normalizeNavigationURL(details.url), expires: Date.now() + 30000 })
    } catch { /* non-HTTP redirects are not accepted */ }
  }

  function current(_message, sender) {
    const record = pendingDestinations.get(sender?.tab?.id)
    if (!record || record.expires <= Date.now()) return { status: 'incomplete', reason_code: 'navigation_context_unavailable' }
    return { status: 'observed', url: record.url }
  }

  async function release(details) {
    if (details.frameId !== 0 || !details.url) return
    let url
    try { url = normalizeNavigationURL(details.url) } catch { return }
    const key = navigationKey(details.tabId, url)
    const id = exceptions.get(key)
    if (!id) return
    exceptions.delete(key)
    await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: [id] }).catch(() => undefined)
  }

  async function settings() {
    await configuring.catch(() => undefined)
    return { secure_browsing: secureBrowsing, navigation_gate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled } }
  }

  browser.webNavigation.onBeforeNavigate.addListener(release)
  browser.webRequest.onBeforeRedirect.addListener(captureRedirect, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] })
  return { configure, evaluate, permit, release, authorizeOverride, settings, current }
}
