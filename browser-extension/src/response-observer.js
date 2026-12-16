import { createSha256 } from './hashing.js'

const responseSelectors = {
  gemini: 'model-response, [data-response-id], .model-response-text, .response-content, [class*="model-response"], [class*="response-content"]',
  microsoft_copilot: '[data-content="ai-response"], [data-testid="response-message"], [data-testid*="ai-response"], [class*="response-message"], [class*="ai-response"], [class*="message-content"]',
}

export function normalizeResponseText(value) {
  return String(value || '')
    .replaceAll('\u0000', '')
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
}

function responseText(element) {
  if (!element || element.closest('script, style, noscript, textarea, input, [contenteditable="true"], form, nav, header, button, svg')) return ''
  if (globalThis.getComputedStyle) {
    const style = globalThis.getComputedStyle(element)
    if (style.display === 'none' || style.visibility === 'hidden') return ''
  }
  const text = normalizeResponseText(element.innerText)
  return text.length >= 8 ? text : ''
}

function conversationID(root, provider) {
  const location = root.location || {}
  return createSha256().update(new TextEncoder().encode(`${provider}|${location.origin || ''}|${location.pathname || ''}`)).digestHex()
}

export function createResponseObserver(provider, root, emit, options = {}) {
  if (!responseSelectors[provider]) throw new Error('unsupported provider')
  if (!root || typeof root.querySelectorAll !== 'function') throw new Error('invalid response root')
  if (typeof emit !== 'function') throw new Error('response handler is required')
  const isEnabled = typeof options.isEnabled === 'function' ? options.isEnabled : () => false
  const idleMs = options.idleMs || 1500
  const observerFactory = options.observerFactory || ((callback) => new MutationObserver(callback))
  const now = options.now || (() => Date.now())
  let timer = null
  let candidate = null
  let lastElement = null
  let lastText = ''
  let stopped = false

  const latest = () => {
    const elements = [...root.querySelectorAll(responseSelectors[provider])]
    for (let index = elements.length - 1; index >= 0; index -= 1) {
      const text = responseText(elements[index])
      if (text) return { element: elements[index], text }
    }
    return null
  }

  const finish = () => {
    timer = null
    if (stopped || !isEnabled()) return
    const current = latest()
    if (!current) return
    if (candidate?.text !== current.text) {
      candidate = current
      timer = setTimeout(finish, idleMs)
      return
    }
    if (root.querySelector('[aria-label*="Stop" i], [data-testid*="stop" i], .stop-generating')) {
      timer = setTimeout(finish, idleMs)
      return
    }
    if (current.element === lastElement && current.text === lastText) return
    lastElement = current.element
    lastText = current.text
    const turn = {
      conversation_id: conversationID(root, provider), turn_id: crypto.randomUUID(),
      complete: true, collected_at: new Date(now()).toISOString(), text: current.text,
    }
    Promise.resolve(emit(turn)).catch(() => undefined)
  }

  const refresh = () => {
    if (stopped || !isEnabled()) return
    const current = latest()
    if (!current) return
    if (candidate?.element !== current.element || candidate?.text !== current.text) {
      candidate = current
      clearTimeout(timer)
      timer = setTimeout(finish, idleMs)
    }
  }

  const observer = observerFactory(refresh)
  observer.observe(root.body || root, { subtree: true, childList: true, characterData: true })
  return {
    refresh,
    close() {
      stopped = true
      clearTimeout(timer)
      observer.disconnect()
    },
  }
}
