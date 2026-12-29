import { createNavigationState } from './navigation-state.js'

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

const regexEscapedCharacters = new Set(['.', '*', '+', '?', '^', '$', '{', '}', '(', ')', '|', '[', ']', '\\'])

function ownedException(rule) {
  if (!Number.isInteger(rule?.id) || rule.id < firstExceptionRuleID || rule.id > maxExceptionRuleID) return undefined
  if (rule.priority !== 100 || rule.action?.type !== 'allow' || Object.keys(rule.action).length !== 1) return undefined
  const condition = rule.condition
  if (!condition || Object.keys(condition).length !== 3 || !Array.isArray(condition.tabIds) || condition.tabIds.length !== 1
    || !Number.isInteger(condition.tabIds[0]) || condition.tabIds[0] < 0
    || !Array.isArray(condition.resourceTypes) || condition.resourceTypes.length !== 1 || condition.resourceTypes[0] !== 'main_frame'
    || typeof condition.regexFilter !== 'string') return undefined
  const filter = condition.regexFilter
  if (filter.length < 2 || filter[0] !== '^' || filter.at(-1) !== '$') return undefined
  let value = ''
  for (let index = 1; index < filter.length - 1; index += 1) {
    const character = filter[index]
    if (character === '\\') {
      index += 1
      if (index >= filter.length - 1 || !regexEscapedCharacters.has(filter[index])) return undefined
      value += filter[index]
    } else {
      if (regexEscapedCharacters.has(character)) return undefined
      value += character
    }
  }
  try {
    const url = normalizeNavigationURL(value)
    if (url !== value || regexExact(url) !== filter) return undefined
    return { id: rule.id, tabID: condition.tabIds[0], url, key: navigationKey(condition.tabIds[0], url) }
  } catch { return undefined }
}

function navigationKey(tabID, url) {
  return `${tabID}\n${url}`
}

function exceptionStateKey(id) {
  return `themis.navigation.v1.exception.${id}`
}

function validExceptionRecord(record, exception, now) {
  return record && record.tabID === exception.tabID && record.url === exception.url
    && Number.isFinite(record.expires) && record.expires > now && record.expires <= now + 30000
}

export function detectBrowserIdentity(value = globalThis.navigator?.userAgent || '') {
  const userAgent = String(value || '')
  const definitions = [
    { family: 'Edge', pattern: /\bEdg\/(\d+(?:\.\d+){0,3})/ },
    { family: 'Chrome', pattern: /\b(?:Chrome|CriOS)\/(\d+(?:\.\d+){0,3})/ },
    { family: 'Firefox', pattern: /\bFirefox\/(\d+(?:\.\d+){0,3})/ },
    { family: 'Safari', pattern: /\bVersion\/(\d+(?:\.\d+){0,3})/ },
  ]
  for (const definition of definitions) {
    const match = userAgent.match(definition.pattern)
    if (match && (definition.family !== 'Safari' || /\bSafari\//.test(userAgent))) return { family: definition.family, version: match[1] }
  }
  return {}
}

export function createNavigationController(native, browser = chrome, version = browser.runtime.getManifest().version, browserIdentity = detectBrowserIdentity(), auditNative = native) {
  if (!browser.webNavigation?.onBeforeNavigate || !browser.declarativeNetRequest?.updateDynamicRules
    || !browser.declarativeNetRequest?.updateSessionRules || !browser.declarativeNetRequest?.getSessionRules) {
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
  const state = createNavigationState(browser)
  const exceptions = new Map()
  const recentAudits = new Map()
  let configuring = Promise.resolve()

  async function syncGateRule() {
    const gateRules = enabled ? [{
      id: gateRuleID,
      priority: 1,
      action: { type: 'redirect', redirect: { extensionPath: '/navigation-gate.html' } },
      condition: { regexFilter: '^https?://.*', requestMethods: ['get'], resourceTypes: ['main_frame'] },
    }] : []
    const searchRules = secureBrowsing.safe_search ? safeSearchRules() : []
    await browser.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [gateRuleID, ...safeSearchRuleIDs], addRules: [...gateRules, ...searchRules] })
  }

  async function reconcileExceptions() {
    const rules = await browser.declarativeNetRequest.getSessionRules()
    const stored = await browser.storage.session.get(null)
    const owned = rules.filter((rule) => Number.isInteger(rule?.id) && rule.id >= firstExceptionRuleID && rule.id <= maxExceptionRuleID)
      .sort((left, right) => left.id - right.id)
    const recovered = new Map()
    const removeRuleIds = []
    const removeStateKeys = []
    const now = Date.now()
    for (const rule of owned) {
      const exception = ownedException(rule)
      const stateKey = exceptionStateKey(rule.id)
      if (!exception || recovered.has(exception.key) || !validExceptionRecord(stored[stateKey], exception, now)) {
        removeRuleIds.push(rule.id)
        removeStateKeys.push(stateKey)
      } else recovered.set(exception.key, exception.id)
    }
    if (removeRuleIds.length) await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds })
    if (removeStateKeys.length) await browser.storage.session.remove(removeStateKeys)
    exceptions.clear()
    for (const [key, id] of recovered) exceptions.set(key, id)
    const highest = recovered.size ? Math.max(...recovered.values()) : maxExceptionRuleID
    nextExceptionID = highest === maxExceptionRuleID ? firstExceptionRuleID : highest + 1
  }

  async function clearExceptions() {
    const rules = await browser.declarativeNetRequest.getSessionRules()
    const ids = rules.filter((rule) => Number.isInteger(rule?.id) && rule.id >= firstExceptionRuleID && rule.id <= maxExceptionRuleID)
      .map((rule) => rule.id)
    exceptions.clear()
    nextExceptionID = firstExceptionRuleID
    await state.clear()
    if (ids.length) await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: ids })
  }

  function allocateExceptionID() {
    const used = new Set(exceptions.values())
    for (let attempts = 0; attempts <= maxExceptionRuleID - firstExceptionRuleID; attempts += 1) {
      const id = nextExceptionID
      nextExceptionID = id === maxExceptionRuleID ? firstExceptionRuleID : id + 1
      if (!used.has(id)) return id
    }
    throw new Error('navigation exception rule IDs exhausted')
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
      if (enabled) await reconcileExceptions()
      else await clearExceptions()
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

  async function prune() {
    await state.prune()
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
        ...(browserIdentity.family ? { browser_family: browserIdentity.family, browser_version: browserIdentity.version } : {}),
        url, capability, reuse_verified: capability === 'password_reuse' && message.reuse_verified === true,
      }, 5000)
    } catch { response = null }
    if (!response || response.status === 'unavailable' || !['allow', 'observe', 'block', 'warn'].includes(response?.decision?.action)) {
      response = {
        ...(response || {}), attempt_id: attemptID, navigation_gate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled },
        decision: failureMode === 'fail_closed'
          ? { action: 'block', reason_code: 'reputation_unavailable', override_allowed: false }
          : { action: 'allow', reason_code: 'agent_unavailable_fail_open', override_allowed: false },
      }
    }
    await prune()
    const expires = Date.now() + 30000
    await state.putAttempt(attemptID, { tabID, url, expires })
    if (['allow', 'observe'].includes(response?.decision?.action)) await state.authorize(tabID, url, attemptID, expires)
    return response
  }

  async function authorizeOverride(message, response) {
    if (response?.decision?.action !== 'allow') return
    const attempt = await state.attempt(message.attempt_id)
    if (!attempt || attempt.expires <= Date.now()) return
    await state.authorize(attempt.tabID, attempt.url, message.attempt_id, attempt.expires)
  }

  async function permit(message, sender) {
    const url = normalizeNavigationURL(message.url)
    const tabID = sender?.tab?.id
    if (!Number.isInteger(tabID) || tabID < 0) return { status: 'incomplete', reason_code: 'invalid_tab' }
    const key = navigationKey(tabID, url)
    const authorization = await state.takeAuthorization(tabID, url)
    if (!authorization || authorization.expires <= Date.now()) return { status: 'incomplete', reason_code: 'navigation_authorization_required' }
    await state.takeDestination(tabID)
    const id = allocateExceptionID()
    if (exceptions.has(key)) {
      await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: [exceptions.get(key)] })
      exceptions.delete(key)
    }
    await browser.declarativeNetRequest.updateSessionRules({ addRules: [{
      id, priority: 100,
      action: { type: 'allow' },
      condition: { regexFilter: regexExact(url), tabIds: [tabID], resourceTypes: ['main_frame'] },
    }] })
    try {
      await browser.storage.session.set({ [exceptionStateKey(id)]: { tabID, url, expires: Date.now() + 30000 } })
    } catch {
      await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: [id] }).catch(() => undefined)
      return { status: 'incomplete', reason_code: 'navigation_authorization_persistence_failed' }
    }
    exceptions.set(key, id)
    return { status: 'observed', reason_code: 'navigation_permitted' }
  }

  async function observeDestination(tabID, url) {
    const now = Date.now()
    for (const [key, expires] of recentAudits) if (expires <= now) recentAudits.delete(key)
    const key = navigationKey(tabID, url)
    if (recentAudits.has(key)) return
    while (recentAudits.size >= 256) recentAudits.delete(recentAudits.keys().next().value)
    recentAudits.set(key, now + 5000)
    try {
      await auditNative.post({
        schema_version: 1, type: 'web_policy', attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(),
        provider: 'browser', action: 'connect', artifact_kind: 'navigation', extension_version: version,
        extension_id: browser.runtime.id, media_type: '', declared_size: 0,
        ...(browserIdentity.family ? { browser_family: browserIdentity.family, browser_version: browserIdentity.version } : {}),
        url, capability: 'web_access_audit', reuse_verified: false,
      }, 5000)
    } catch { /* passive Audit never delays or blocks navigation */ }
  }

  function captureCommitted(details) {
    if (details.frameId !== 0 || !Number.isInteger(details.tabId)) return
    try {
      const url = normalizeNavigationURL(details.url)
      void observeDestination(details.tabId, url)
    } catch { /* only bounded HTTP(S) destinations are observed */ }
  }

  function captureRequest(details) {
    if (details.method !== 'GET' || details.frameId !== 0 || !Number.isInteger(details.tabId)) return
    try {
      const url = normalizeNavigationURL(details.url)
      const authorized = exceptions.has(navigationKey(details.tabId, url))
      if (enabled && !authorized) void state.putDestination(details.tabId, url, Date.now() + 30000).catch(() => undefined)
    } catch { /* non-HTTP redirects are not accepted */ }
  }

  function captureRedirect(details) {
    if (details.frameId !== 0 || !Number.isInteger(details.tabId) || !details.redirectUrl?.startsWith(browser.runtime.getURL('navigation-gate.html'))) return
    try {
      const url = normalizeNavigationURL(details.url)
      void state.putDestination(details.tabId, url, Date.now() + 30000).catch(() => undefined)
    } catch { /* non-HTTP redirects are not accepted */ }
  }

  async function current(_message, sender) {
    const tabID = sender?.tab?.id
    if (!Number.isInteger(tabID)) return { status: 'incomplete', reason_code: 'navigation_context_unavailable' }
    const deadline = Date.now() + 2000
    for (;;) {
      const record = await state.destination(tabID)
      if (record) return { status: 'observed', url: record.url }
      if (Date.now() >= deadline) return { status: 'incomplete', reason_code: 'navigation_context_unavailable' }
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
  }

  async function release(details) {
    if (details.frameId !== 0 || !details.url) return
    await configuring.catch(() => undefined)
    let url
    try { url = normalizeNavigationURL(details.url) } catch { return }
    const key = navigationKey(details.tabId, url)
    const id = exceptions.get(key)
    if (!id) return
    try {
      await browser.declarativeNetRequest.updateSessionRules({ removeRuleIds: [id] })
    } catch { return }
    exceptions.delete(key)
    await browser.storage.session.remove(exceptionStateKey(id))
  }

  async function settings() {
    await configuring.catch(() => undefined)
    return { secure_browsing: secureBrowsing, navigation_gate: { enabled, failure_mode: failureMode, download_enabled: downloadEnabled } }
  }

  browser.webNavigation.onBeforeNavigate.addListener(release)
  browser.webNavigation.onCommitted?.addListener(captureCommitted)
  browser.webRequest.onBeforeRequest?.addListener(captureRequest, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] })
  browser.webRequest.onBeforeRedirect.addListener(captureRedirect, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] })
  return { configure, evaluate, permit, release, authorizeOverride, settings, current }
}
