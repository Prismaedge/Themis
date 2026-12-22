const domainPattern = /^(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$/
const urlPattern = /^https:\/\/(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d+)?\/[^\s]*$/i
const inspectionModes = new Set(['discovery', 'conversation'])

const requiredCopilotBypass = [
  ['*.msauth.net', 'https://*.msauth.net/*'],
  ['*.msftauth.net', 'https://*.msftauth.net/*'],
  ['browser.events.data.microsoft.com', 'https://browser.events.data.microsoft.com/*'],
]
const copilotInspectionDomains = ['copilot.com', 'copilot.microsoft.com', 'copilot.cloud.microsoft', 'substrate.office.com', 'go.trouter.skype.com', 'ms-sso.copilot.com', 'ms-sso.copilot.microsoft.com', 'graph.microsoft.com']
const copilotInspectionURLs = ['https://copilot.com/chat/*', 'https://substrate.office.com/m365Copilot/Chathub/*']
const geminiConversationDomains = ['gemini.google.com', 'geminiweb-pa.clients6.google.com', 'push.clients6.google.com']

export function defaultConnectionProfiles() {
  const now = new Date().toISOString()
  return [
    { id: 'copilot', provider: 'Microsoft Copilot', enabled: true, inspection_mode: 'conversation', inspection_domains: [...copilotInspectionDomains], inspection_urls: [...copilotInspectionURLs], bypass_domains: ['*.cloudflare.com', '*.microsoftonline.com', 'login.microsoft.com', 'login.live.com', ...requiredCopilotBypass.map(([domain]) => domain)], bypass_urls: ['https://*.cloudflare.com/*', 'https://*.microsoftonline.com/*', 'https://login.microsoft.com/*', 'https://login.live.com/*', ...requiredCopilotBypass.map(([, url]) => url)], updated_at: now },
    { id: 'gemini', provider: 'Gemini', enabled: true, inspection_mode: 'conversation', inspection_domains: [...geminiConversationDomains, 'aistudio.google.com', 'generativelanguage.googleapis.com'], inspection_urls: ['https://gemini.google.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'deepseek', provider: 'DeepSeek', enabled: true, inspection_mode: 'discovery', inspection_domains: ['chat.deepseek.com', 'api.deepseek.com'], inspection_urls: ['https://chat.deepseek.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'kimi', provider: 'Kimi', enabled: true, inspection_mode: 'discovery', inspection_domains: ['kimi.com', 'kimi.moonshot.cn', 'api.moonshot.cn', 'api.moonshot.ai'], inspection_urls: ['https://kimi.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'grok', provider: 'Grok', enabled: true, inspection_mode: 'discovery', inspection_domains: ['grok.com', 'x.ai', 'api.x.ai'], inspection_urls: ['https://grok.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'gmail', provider: 'Gmail', application_kind: 'web', enabled: true, inspection_mode: 'discovery', inspection_domains: ['mail.google.com'], inspection_urls: ['https://mail.google.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'outlook', provider: 'Outlook', application_kind: 'web', enabled: true, inspection_mode: 'discovery', inspection_domains: ['outlook.office.com', 'outlook.office365.com', 'outlook.live.com'], inspection_urls: ['https://outlook.office.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'facebook', provider: 'Facebook', application_kind: 'social', enabled: true, inspection_mode: 'discovery', inspection_domains: ['facebook.com', 'www.facebook.com', 'm.facebook.com', 'messenger.com'], inspection_urls: ['https://www.facebook.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'onedrive', provider: 'OneDrive', application_kind: 'cloud', enabled: true, inspection_mode: 'discovery', inspection_domains: ['onedrive.live.com', '*.sharepoint.com'], inspection_urls: ['https://onedrive.live.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
    { id: 'google_drive', provider: 'Google Drive', application_kind: 'cloud', enabled: true, inspection_mode: 'discovery', inspection_domains: ['drive.google.com'], inspection_urls: ['https://drive.google.com/*'], bypass_domains: [], bypass_urls: [], updated_at: now },
  ]
}

export function ensureConnectionProfiles(store) {
  const defaults = defaultConnectionProfiles()
  if (!Array.isArray(store.connection_profiles)) store.connection_profiles = defaults
  for (const profile of store.connection_profiles) {
    const fallback = defaults.find((item) => item.id === profile.id)
    if (!fallback) continue
    let migrated = false
    for (const field of ['inspection_mode', 'inspection_domains', 'inspection_urls']) {
      if (profile[field] === undefined) { profile[field] = fallback[field]; migrated = true }
    }
    if (migrated) profile.updated_at = new Date().toISOString()
  }
  const copilot = store.connection_profiles.find((profile) => profile.id === 'copilot')
  if (copilot) {
    copilot.bypass_domains ||= []
    copilot.bypass_urls ||= []
    let migrated = false
    for (const [domain, url] of [['*.cloudflare.com', 'https://*.cloudflare.com/*'], ...requiredCopilotBypass]) {
      if (!copilot.bypass_domains.includes(domain)) { copilot.bypass_domains.push(domain); migrated = true }
      if (!copilot.bypass_urls.includes(url)) { copilot.bypass_urls.push(url); migrated = true }
    }
    copilot.inspection_domains ||= []
    for (const domain of ['graph.microsoft.com']) {
      if (!copilot.inspection_domains.includes(domain)) { copilot.inspection_domains.push(domain); migrated = true }
    }
    if (migrated) copilot.updated_at = new Date().toISOString()
  }
  const gemini = store.connection_profiles.find((profile) => profile.id === 'gemini')
  if (gemini?.inspection_mode === 'conversation') {
    let migrated = false
    for (const domain of geminiConversationDomains) {
      if (!gemini.inspection_domains.includes(domain)) { gemini.inspection_domains.push(domain); migrated = true }
    }
    if (migrated) gemini.updated_at = new Date().toISOString()
  }
  for (const fallback of defaults) {
    if (store.connection_profiles.some((profile) => profile.id === fallback.id)) continue
    store.connection_profiles.push({
      ...fallback,
      inspection_domains: [...fallback.inspection_domains], inspection_urls: [...fallback.inspection_urls],
      bypass_domains: [...fallback.bypass_domains], bypass_urls: [...fallback.bypass_urls],
    })
  }
  return store.connection_profiles
}

export function signedConnectionProfiles(store) {
  return ensureConnectionProfiles(store).map((profile) => ({
    id: profile.id,
    provider: profile.provider,
    enabled: profile.enabled,
    // Keep this serialization order aligned with the signed Go profile DTO.
    bypass_domains: [...profile.bypass_domains],
    bypass_urls: [...profile.bypass_urls],
    inspection_mode: profile.inspection_mode,
    inspection_domains: [...profile.inspection_domains],
    inspection_urls: [...profile.inspection_urls],
  }))
}

function validateList(value, pattern, name) {
  if (!Array.isArray(value) || value.length > 20 || value.some((item) => typeof item !== 'string' || item.length > 512 || !pattern.test(item))) throw new Error(`${name} contains an invalid or excessive entry`)
  return [...new Set(value.map((item) => item.trim()).filter(Boolean))]
}

export function updateConnectionProfile(store, id, patch) {
  const profile = ensureConnectionProfiles(store).find((item) => item.id === id)
  if (!profile) return undefined
  if (typeof patch.enabled === 'boolean') profile.enabled = patch.enabled
  if (patch.inspection_mode !== undefined) {
    if (!inspectionModes.has(patch.inspection_mode)) throw new Error('inspection_mode must be discovery or conversation')
    profile.inspection_mode = patch.inspection_mode
  }
  if (patch.inspection_domains !== undefined) profile.inspection_domains = validateList(patch.inspection_domains, domainPattern, 'inspection_domains')
  if (patch.inspection_urls !== undefined) profile.inspection_urls = validateList(patch.inspection_urls, urlPattern, 'inspection_urls')
  if (patch.bypass_domains !== undefined) profile.bypass_domains = validateList(patch.bypass_domains, domainPattern, 'bypass_domains')
  if (patch.bypass_urls !== undefined) profile.bypass_urls = validateList(patch.bypass_urls, urlPattern, 'bypass_urls')
  if (typeof patch.enabled !== 'boolean' && ['inspection_mode', 'inspection_domains', 'inspection_urls', 'bypass_domains', 'bypass_urls'].every((field) => patch[field] === undefined)) throw new Error('provide enabled, inspection settings, or bypass settings')
  profile.updated_at = new Date().toISOString()
  ensureConnectionProfiles(store)
  return profile
}
