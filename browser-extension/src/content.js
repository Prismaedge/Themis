import { captureWithProvider } from './provider-adapters.js'
import { applicationForProvider, providerForOrigin } from './application-catalog.js'
import { emitCaptureEvent } from './capture-events.js'
import { createResponseObserver } from './response-observer.js'

// A released prompt needs the user's own trusted gesture to submit. The hint
// is informational only and contains no prompt content.
function showApprovedHint() {
  const existing = document.querySelector('[data-themis-approved-hint]')
  if (existing) existing.remove()
  const hint = document.createElement('div')
  hint.setAttribute('data-themis-approved-hint', 'true')
  hint.setAttribute('role', 'status')
  hint.style.cssText = 'position:fixed;bottom:96px;left:50%;transform:translateX(-50%);z-index:2147483647;background:#0e1d28;color:#5eead4;border:1px solid #0d9488;border-radius:10px;padding:12px 20px;font:14px system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,0.4)'
  hint.textContent = 'Themis approved this prompt. Press Enter or the send button to submit it.'
  document.body.append(hint)
  setTimeout(() => hint.remove(), 8000)
}

function showObservation(response) {
  if (!response) return
  if (response.reason_code === 'approved_resubmit') showApprovedHint()
  document.documentElement.dataset.themisObservation = `${response.status || 'unavailable'}:${response.reason_code || 'agent_unavailable'}`
}

// Accessible hold dialog for signed warn decisions. Administrator-controlled
// warning text only; file contents and matched values are never displayed.
function showWarningDialog(decision) {
  return new Promise((resolve) => {
    const overlay = document.createElement('div')
    overlay.setAttribute('role', 'presentation')
    overlay.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:rgba(4,12,20,0.72);display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif'
    const dialog = document.createElement('div')
    dialog.setAttribute('role', 'dialog')
    dialog.setAttribute('aria-modal', 'true')
    dialog.setAttribute('aria-label', 'Themis sensitive data warning')
    dialog.style.cssText = 'max-width:480px;width:calc(100% - 48px);background:#0e1d28;color:#e2e8f0;border:1px solid #334155;border-radius:12px;padding:20px;box-shadow:0 16px 48px rgba(0,0,0,0.5)'
    const title = document.createElement('h2')
    title.style.cssText = 'margin:0 0 8px;font-size:16px;font-weight:600'
    title.textContent = 'Themis held this submission for review'
    const message = document.createElement('p')
    message.style.cssText = 'margin:0 0 12px;font-size:14px;line-height:1.5;color:#cbd5e1'
    message.textContent = String(decision.warning_text || 'Sensitive content may be leaving the approved boundary.')
    dialog.append(title, message)
    if (decision.policy_url) {
      const link = document.createElement('a')
      link.href = decision.policy_url
      link.target = '_blank'
      link.rel = 'noopener noreferrer'
      link.textContent = 'View the organization policy'
      link.style.cssText = 'display:inline-block;margin-bottom:12px;font-size:13px;color:#5eead4'
      dialog.append(link)
    }
    let justificationInput = null
    if (decision.override_reason_required) {
      const label = document.createElement('label')
      label.style.cssText = 'display:block;margin-bottom:12px;font-size:13px;color:#94a3b8'
      label.textContent = 'Justification (required)'
      justificationInput = document.createElement('textarea')
      justificationInput.maxLength = 1000
      justificationInput.rows = 3
      justificationInput.style.cssText = 'display:block;width:100%;box-sizing:border-box;margin-top:6px;padding:8px;border-radius:8px;border:1px solid #475569;background:#0b1721;color:#e2e8f0;font-size:13px'
      label.append(justificationInput)
      dialog.append(label)
    }
    const controls = document.createElement('div')
    controls.style.cssText = 'display:flex;gap:12px;justify-content:flex-end'
    const cancel = document.createElement('button')
    cancel.type = 'button'
    cancel.textContent = 'Cancel'
    cancel.style.cssText = 'min-height:40px;padding:0 16px;border-radius:8px;border:1px solid #475569;background:transparent;color:#e2e8f0;font-size:14px;cursor:pointer'
    const proceed = document.createElement('button')
    proceed.type = 'button'
    proceed.textContent = 'Continue anyway'
    proceed.style.cssText = 'min-height:40px;padding:0 16px;border-radius:8px;border:1px solid #0d9488;background:#0d9488;color:#04202b;font-size:14px;font-weight:600;cursor:pointer'
    controls.append(cancel, proceed)
    dialog.append(controls)
    overlay.append(dialog)
    const finish = (answer) => {
      overlay.remove()
      resolve(answer)
    }
    cancel.addEventListener('click', () => finish({ proceed: false, justification: '' }))
    proceed.addEventListener('click', () => {
      const justification = justificationInput ? justificationInput.value.trim() : ''
      if (decision.override_reason_required && !justification) {
        justificationInput?.focus()
        return
      }
      finish({ proceed: true, justification })
    })
    overlay.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') finish({ proceed: false, justification: '' })
    })
    document.body.append(overlay)
    cancel.focus()
  })
}

// Prompt gate state is cached in page context because the submission hold
// decision must be synchronous. It refreshes on load, focus, and an interval.
let promptGateState = { hold: false, fail_closed: false, disabled: false }
let responseObserver

async function refreshPromptGate(provider) {
  try {
    const gate = await chrome.runtime.sendMessage({ type: 'themis.prompt.gate', provider })
    if (gate && typeof gate.hold === 'boolean') promptGateState = { hold: gate.hold, fail_closed: gate.fail_closed === true, disabled: gate.disabled === true, semantic_analysis: gate.semantic_analysis }
    responseObserver?.refresh()
  } catch { /* keep the last known gate projection */ }
}

const provider = providerForOrigin(location.origin)
const application = applicationForProvider(provider)
if (application) {
  captureWithProvider(provider, document, (event) => emitCaptureEvent(event, showObservation), showObservation, {
    onWarn: showWarningDialog,
    promptGate: () => promptGateState,
  })
  if (application.response) {
    responseObserver = createResponseObserver(provider, document, async (turn) => {
      const response = await chrome.runtime.sendMessage({ type: 'themis.semantic.turn', provider, ...turn })
      showObservation(response)
    }, { isEnabled: () => promptGateState.semantic_analysis?.enabled === true })
  }
  void refreshPromptGate(provider)
  document.addEventListener('visibilitychange', () => { if (!document.hidden) void refreshPromptGate(provider) })
  setInterval(() => { void refreshPromptGate(provider) }, 30000)
}
