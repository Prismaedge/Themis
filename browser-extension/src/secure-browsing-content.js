import { createPasswordVerifier } from './password-verifier.js'

function wildcard(pattern, value) {
  const escaped = pattern.toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.')
  return new RegExp(`^${escaped}$`).test(value.toLowerCase())
}

export function destinationMatches(patterns, rawURL) {
  const parsed = new URL(rawURL)
  const host = parsed.hostname.toLowerCase()
  return (patterns || []).some((entry) => {
    const pattern = String(entry || '').trim().toLowerCase()
    if (!pattern) return false
    if (/^[a-z0-9.-]+$/.test(pattern)) return host === pattern || host.endsWith(`.${pattern}`)
    return wildcard(pattern, host) || wildcard(pattern, rawURL)
  })
}

function passwordFrom(form) {
  const fields = [...form.querySelectorAll('input[type="password"]')].filter((field) => typeof field.value === 'string' && field.value.length > 0 && !field.disabled)
  return fields.at(-1)?.value || ''
}

function replay(form, submitter, approved) {
  approved.add(form)
  if (typeof form.requestSubmit === 'function') form.requestSubmit(submitter instanceof HTMLElement && submitter.form === form ? submitter : undefined)
  else form.submit()
}

async function decisionFor(response) {
  if (response?.decision?.action !== 'warn') return response?.decision?.action === 'allow' || response?.decision?.action === 'observe'
  const decision = response.decision
  if (!window.confirm(String(decision.warning_text || 'A protected password is being reused on this destination.'))) return false
  if (!decision.override_allowed) return false
  let justification = ''
  if (decision.override_reason_required) {
    justification = String(window.prompt('Justification required by your organization:', '') || '').trim()
    if (!justification) return false
  }
  const override = await chrome.runtime.sendMessage({ type: 'themis.override', attempt_id: response.attempt_id, artifact_id: response.artifact_id, justification })
  return override?.decision?.action === 'allow'
}

export function startPasswordReuseSensor(root = document) {
  const verifier = createPasswordVerifier(chrome.storage.local)
  const approved = new WeakSet()
  const held = new WeakSet()
  let settings = { password_reuse_action: 'off', protected_destinations: [], exclusions: [] }
  let failureMode = 'fail_open'

  async function refresh(configure = false) {
    try {
      const response = await chrome.runtime.sendMessage({ type: configure ? 'themis.navigation.configure' : 'themis.secure.config' })
      if (response?.secure_browsing) settings = response.secure_browsing
      if (response?.navigation_gate?.failure_mode) failureMode = response.navigation_gate.failure_mode
      if (settings.password_reuse_action === 'off' || !settings.protected_destinations?.length) await verifier.clear()
    } catch { /* retain the last signed projection */ }
  }

  root.addEventListener('submit', (event) => {
    const form = event.target
    if (!(form instanceof HTMLFormElement)) return
    if (approved.has(form)) {
      approved.delete(form)
      return
    }
    if (settings.password_reuse_action === 'off' || !settings.protected_destinations?.length || destinationMatches(settings.exclusions, location.href)) return
    const password = passwordFrom(form)
    if (!password) return
    if (destinationMatches(settings.protected_destinations, location.href)) {
      void verifier.enroll(password).catch(() => undefined)
      return
    }
    event.preventDefault()
    event.stopImmediatePropagation()
    if (held.has(form)) return
    held.add(form)
    void (async () => {
      let reused = false
      try { reused = await verifier.verify(password) } catch {
        document.documentElement.dataset.themisSecureBrowsing = 'verifier_unavailable'
        if (failureMode === 'fail_open') replay(form, event.submitter, approved)
        return
      }
      if (!reused) {
        replay(form, event.submitter, approved)
        return
      }
      const response = await chrome.runtime.sendMessage({ type: 'themis.navigation.evaluate', url: location.href, capability: 'password_reuse', reuse_verified: true })
      document.documentElement.dataset.themisSecureBrowsing = `${response?.status || 'unavailable'}:${response?.decision?.action || 'unknown'}`
      if (await decisionFor(response)) replay(form, event.submitter, approved)
    })().catch(() => {
      document.documentElement.dataset.themisSecureBrowsing = 'inspection_unavailable'
      if (failureMode === 'fail_open') replay(form, event.submitter, approved)
    }).finally(() => { held.delete(form) })
  }, true)

  void refresh(false)
  root.addEventListener('visibilitychange', () => { if (!document.hidden) void refresh(true) })
  return { refresh }
}

if (typeof document !== 'undefined' && typeof chrome !== 'undefined') startPasswordReuseSensor()
