import { applicationForProvider, providerForOrigin } from './application-catalog.js'
import { replayFileAction, stageFiles } from './upload-gate.js'
import { holdPromptSubmission } from './prompt-gate.js'
import { capturePasteSelection, insertPastedText } from './paste-gate.js'
import { copySelection, replayCopiedText } from './copy-gate.js'

export { providerForOrigin }

export function normalizeAction(action) {
  if (!['paste', 'copy', 'file_select', 'drop', 'submit'].includes(action)) throw new Error('unsupported action')
  return action
}

const editorSelectors = '[contenteditable="true"], textarea'
const fileSelector = 'input[type="file"]'

function editorText(root) {
  const editor = root.querySelector(editorSelectors)
  if (!editor) return ''
  return typeof editor.value === 'string' ? editor.value : editor.innerText || ''
}

function holdSubmission(event, report) {
  event.preventDefault()
  event.stopImmediatePropagation()
  report({ status: 'incomplete', reason_code: 'inspection_pending' })
}

function defaultOverrideRequest(message) {
  return chrome.runtime.sendMessage({ type: 'themis.override', ...message })
}

export function captureWithProvider(provider, root, emit, report = () => {}, options = {}) {
  const application = applicationForProvider(provider)
  if (!application) throw new Error('unsupported provider')
  if (!root || typeof root.addEventListener !== 'function') throw new Error('invalid capture root')
  const submitSelectors = application.submitSelectors.join(', ')
  const notify = typeof emit === 'function' ? emit : () => {}
  const outcome = typeof report === 'function' ? report : () => {}
  const onWarn = typeof options.onWarn === 'function' ? options.onWarn : null
  const onOverride = typeof options.onOverride === 'function' ? options.onOverride : defaultOverrideRequest
  const promptGate = typeof options.promptGate === 'function' ? options.promptGate : () => ({ hold: false, fail_closed: false, disabled: false })
  let pendingUploads = 0
  let replaying = false
  const resolveWarn = async (response) => {
    const decision = response.decision
    if (!decision.override_allowed || !onWarn) {
      outcome({ status: 'blocked', reason_code: 'warn_cancelled' })
      return false
    }
    let answer
    try { answer = await onWarn(decision, response) } catch { answer = null }
    if (!answer?.proceed) {
      outcome({ status: 'blocked', reason_code: 'warn_cancelled' })
      return false
    }
    let override
    try { override = await onOverride({ attempt_id: response.attempt_id, artifact_id: response.artifact_id, justification: String(answer.justification || '') }) } catch { override = null }
    if (override?.decision?.action !== 'allow') {
      outcome({ status: 'blocked', reason_code: override?.reason_code || 'override_rejected' })
      return false
    }
    return true
  }
  const inspectHeldPaste = async (editor, range, text, gate) => {
    let response
    try { response = await notify({ action: 'paste', provider, text }) } catch { response = { status: 'unavailable', reason_code: 'agent_unavailable' } }
    if (response?.decision?.action === 'block') {
      outcome({ status: 'blocked', reason_code: response.decision.reason_code || 'sensitive_data' })
      return
    }
    if (response?.decision?.action === 'warn' && !(await resolveWarn(response))) return
    if (response?.status !== 'observed' && gate.fail_closed && response?.decision?.action !== 'allow') {
      outcome({ status: 'blocked', reason_code: response?.reason_code || 'agent_unavailable' })
      return
    }
    let inserted = false
    try { inserted = insertPastedText(editor, range, text) } catch { inserted = false }
    outcome(inserted ? { status: 'observed', reason_code: 'paste_applied' } : { status: 'incomplete', reason_code: 'paste_replay_failed' })
  }
  const onPaste = (event) => {
    const gate = promptGate()
    if (!application.paste || gate.disabled) return
    const text = event.clipboardData?.getData('text/plain') || ''
    if (!text) return
    if (!gate.hold) {
      void Promise.resolve(notify({ action: 'paste', provider, text })).catch(() => undefined)
      return
    }
    const editor = event.target?.closest?.(editorSelectors) || root.querySelector(editorSelectors)
    const range = capturePasteSelection(event, editor)
    holdSubmission(event, outcome)
    void inspectHeldPaste(editor, range, text, gate)
  }
  const inspectHeldCopy = async (text, gate) => {
    let response
    try { response = await notify({ action: 'copy', provider, text }) } catch { response = { status: 'unavailable', reason_code: 'agent_unavailable' } }
    if (response?.decision?.action === 'block') {
      outcome({ status: 'blocked', reason_code: response.decision.reason_code || 'sensitive_data' })
      return
    }
    if (response?.decision?.action === 'warn' && !(await resolveWarn(response))) return
    if (response?.status !== 'observed' && gate.fail_closed && response?.decision?.action !== 'allow') {
      outcome({ status: 'blocked', reason_code: response?.reason_code || 'agent_unavailable' })
      return
    }
    let copied = false
    try { copied = await replayCopiedText(root, text) } catch { copied = false }
    outcome(copied ? { status: 'observed', reason_code: 'copy_applied' } : { status: 'incomplete', reason_code: 'copy_replay_failed' })
  }
  const onCopy = (event) => {
    const gate = promptGate()
    if (!application.copy || gate.disabled) return
    const text = copySelection(root)
    if (!text) return
    if (!gate.hold) {
      void Promise.resolve(notify({ action: 'copy', provider, text })).catch(() => undefined)
      return
    }
    holdSubmission(event, outcome)
    void inspectHeldCopy(text, gate)
  }
  const onFiles = async (event, action) => {
    if (replaying || !application.upload || promptGate().disabled) return
    const files = stageFiles(event)
    if (!files.length) return
    pendingUploads += 1
    try {
      const responses = []
      for (const file of files) {
        try {
          responses.push(await notify({ action, provider, file }))
        } catch {
          const response = { status: 'unavailable', reason_code: 'agent_unavailable' }
          outcome(response)
          responses.push(response)
        }
      }
      const blocked = responses.find((response) => response?.decision?.action === 'block')
      if (blocked) {
        outcome({ status: 'blocked', reason_code: blocked.decision.reason_code || blocked.reason_code || 'sensitive_data' })
        return
      }
      for (const response of responses) {
        if (response?.decision?.action === 'warn' && !(await resolveWarn(response))) return
      }
      replaying = true
      try {
        replayFileAction(event, files)
      } finally {
        replaying = false
      }
    } finally {
      pendingUploads -= 1
    }
  }
  const onChange = (event) => {
    if (replaying) return
    if (event.target?.matches?.(fileSelector)) return onFiles(event, 'file_select')
  }
  const onDrop = (event) => onFiles(event, 'drop')
  let keyboardSubmit = null
  // A released prompt is resubmitted by the user's own trusted gesture.
  // Providers such as Gemini ignore synthetic Enter/click events, so an
  // automatic replay can never deliver the prompt; the approval token lets
  // the next identical submission pass the gate once without holding.
  let approvedPrompt = null
  const normalizePromptText = (text) => String(text || '').replace(/\s+/g, ' ').trim()
  const takeApprovedPrompt = (text) => {
    if (!approvedPrompt) return false
    if (Date.now() >= approvedPrompt.expires) {
      approvedPrompt = null
      return false
    }
    // The approval lasts the full window: a submission attempt that never
    // reached the provider (for example a lost-focus Enter) must not consume
    // it and force the user through the warning again. Whitespace in a rich
    // editor is normalized before comparison.
    return approvedPrompt.text === normalizePromptText(text)
  }
  const inspectHeldPrompt = async (event, text) => {
    const gate = promptGate()
    let response
    try {
      response = await notify({ action: 'submit', provider, text })
    } catch {
      response = { status: 'unavailable', reason_code: 'agent_unavailable' }
    }
    if (response?.decision?.action === 'block') {
      outcome({ status: 'blocked', reason_code: response.decision.reason_code || 'sensitive_data' })
      return
    }
    if (response?.decision?.action === 'warn' && !(await resolveWarn(response))) return
    if (response?.status !== 'observed' && gate.fail_closed && response?.decision?.action !== 'allow') {
      outcome({ status: 'blocked', reason_code: response?.reason_code || 'agent_unavailable' })
      return
    }
    approvedPrompt = { text: normalizePromptText(text), expires: Date.now() + 30000 }
    outcome({ status: 'observed', reason_code: 'approved_resubmit' })
  }
  const onKeydown = (event) => {
    if (replaying || !application.text || promptGate().disabled) return
    if (event.key !== 'Enter' || event.defaultPrevented || event.isComposing || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey) return
    if (!event.target?.closest?.(editorSelectors)) return
    if (pendingUploads > 0) {
      keyboardSubmit = null
      holdSubmission(event, outcome)
      return
    }
    const text = editorText(root)
    keyboardSubmit = { text, at: Date.now() }
    if (takeApprovedPrompt(text)) {
      notify({ action: 'submit', provider, text })
      return
    }
    if (promptGate().hold) {
      holdPromptSubmission(event)
      void inspectHeldPrompt(event, text)
      return
    }
    notify({ action: 'submit', provider, text })
  }
  const onSubmit = (event) => {
    if (replaying || !application.text || promptGate().disabled) return
    if (!event.target?.closest?.(submitSelectors)) return
    if (pendingUploads > 0) {
      holdSubmission(event, outcome)
      return
    }
    const text = editorText(root)
    if (keyboardSubmit && keyboardSubmit.text === text && Date.now() - keyboardSubmit.at < 750) {
      keyboardSubmit = null
      return
    }
    if (takeApprovedPrompt(text)) {
      notify({ action: 'submit', provider, text })
      return
    }
    if (promptGate().hold) {
      holdPromptSubmission(event)
      void inspectHeldPrompt(event, text)
      return
    }
    notify({ action: 'submit', provider, text })
  }
  if (application.paste) root.addEventListener('paste', onPaste, true)
  if (application.copy) root.addEventListener('copy', onCopy, true)
  if (application.upload) {
    root.addEventListener('change', onChange, true)
    root.addEventListener('drop', onDrop, true)
  }
  if (application.text) {
    root.addEventListener('keydown', onKeydown, true)
    root.addEventListener('click', onSubmit, true)
  }
  return () => {
    if (application.paste) root.removeEventListener('paste', onPaste, true)
    if (application.copy) root.removeEventListener('copy', onCopy, true)
    if (application.upload) {
      root.removeEventListener('change', onChange, true)
      root.removeEventListener('drop', onDrop, true)
    }
    if (application.text) {
      root.removeEventListener('keydown', onKeydown, true)
      root.removeEventListener('click', onSubmit, true)
    }
  }
}
