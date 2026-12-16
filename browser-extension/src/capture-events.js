import { fileChunks, base64Encode } from './attempts.js'
import { extractPdfText } from './pdf-text.js'

function reportResponse(response, show) {
  show(response)
  return response
}

function fileExtension(file) {
  const name = String(file.name || '').toLowerCase()
  const extension = name.includes('.') ? name.slice(name.lastIndexOf('.')) : ''
  return /^\.[a-z0-9]{1,10}$/.test(extension) ? extension : '.unsupported'
}

async function submitPrompt(event, show) {
  return reportResponse(await chrome.runtime.sendMessage({ type: 'themis.prompt', provider: event.provider, action: event.action, text: event.text }), show)
}

async function inspectFile(event, show) {
  const file = event.file
  const gate = await chrome.runtime.sendMessage({ type: 'themis.prompt.gate', provider: event.provider })
  if (gate?.disabled) return reportResponse({ status: 'observed', reason_code: 'inspection_disabled' }, show)
  const extension = fileExtension(file)
  let inspectionText = ''
  if (extension === '.pdf') {
    try {
      inspectionText = await extractPdfText(new Uint8Array(await file.arrayBuffer()))
    } catch (cause) {
      // Only the local fixture exposes parser diagnostics; provider pages do not.
      if (globalThis.document?.documentElement?.dataset?.themisProvider) {
        document.documentElement.dataset.themisPdfError = String(cause?.message || 'unsupported').slice(0, 160)
      }
      // The agent records a PDF without verified extracted text as incomplete.
    }
  }
  const started = await chrome.runtime.sendMessage({
    type: 'themis.file.start', provider: event.provider, action: event.action,
    mediaType: file.type || 'application/octet-stream', size: file.size, fileExtension: extension,
  })
  if (started.status !== 'observed' || started.reason_code === 'inspection_disabled') return reportResponse(started, show)
  try {
    for await (const chunk of fileChunks(file)) {
      const response = await chrome.runtime.sendMessage({ type: 'themis.file.chunk', attempt_id: started.attempt_id, content_base64: base64Encode(chunk) })
      if (response.status !== 'observed') return reportResponse(response, show)
    }
    const completion = { type: 'themis.file.complete', attempt_id: started.attempt_id }
    if (inspectionText) completion.inspection_text_base64 = base64Encode(new TextEncoder().encode(inspectionText))
    return reportResponse(await chrome.runtime.sendMessage(completion), show)
  } catch {
    return reportResponse(await chrome.runtime.sendMessage({ type: 'themis.abort', attempt_id: started.attempt_id }), show)
  }
}

export async function emitCaptureEvent(event, show) {
  try {
    if (event.action === 'paste') return
    if (event.file) return inspectFile(event, show)
    if (event.action === 'submit') return submitPrompt(event, show)
  } catch {
    return reportResponse({ status: 'unavailable', reason_code: 'agent_unavailable' }, show)
  }
}
