import { normalizeNavigationURL } from './navigation.js'

const byID = (id) => document.getElementById(id)
let destination = ''
let downloadID = null
let pending = null

function status(text, error = false) {
  byID('status').textContent = text
  byID('status').className = error ? 'error' : ''
}

function blocked(title, description) {
  byID('title').textContent = title
  byID('description').textContent = description
  byID('warning').hidden = true
}

async function proceed(response) {
  if (response?.decision?.action !== 'allow' && response?.decision?.action !== 'observe') {
    status('The exception was not authorized. This activity remains blocked.', true)
    return
  }
  if (downloadID !== null) {
    const resumed = await chrome.runtime.sendMessage({ type: 'themis.download.resume', download_id: downloadID })
    if (resumed?.status !== 'observed') {
      status('The download authorization expired or could not be applied. The download remains paused.', true)
      return
    }
    byID('title').textContent = 'Download authorized'
    byID('description').textContent = 'The signed exception was accepted and the paused download has resumed.'
    byID('warning').hidden = true
    status('You can close this page.')
    window.close()
    return
  }
  const permitted = await chrome.runtime.sendMessage({ type: 'themis.navigation.permit', url: destination })
  if (permitted?.status !== 'observed') {
    status('The one-time browser exception could not be created. This navigation remains blocked.', true)
    return
  }
  window.location.replace(destination)
}

function showAsk(response) {
  pending = response
  const decision = response.decision
  byID('title').textContent = downloadID === null ? 'Confirm before continuing' : 'Confirm this download'
  byID('description').textContent = downloadID === null ? 'Themis matched an Ask policy for this destination.' : 'Themis paused this download for a policy decision. File content has not been inspected by this local metadata path.'
  byID('warning').hidden = false
  byID('warning-text').textContent = decision.warning_text || 'This activity requires confirmation.'
  byID('continue').hidden = decision.override_allowed !== true
  byID('justification-label').hidden = false
  byID('justification').required = decision.override_reason_required === true
  byID('justification-hint').hidden = decision.override_reason_required !== true
  if (decision.policy_url) {
    try {
      const link = new URL(decision.policy_url)
      if (['http:', 'https:'].includes(link.protocol)) {
        byID('policy-link').href = link.toString()
        byID('policy-link').hidden = false
      }
    } catch { /* invalid optional policy links are not rendered */ }
  }
  byID('continue').onclick = async () => {
    const justification = byID('justification').value.trim()
    if (decision.override_reason_required && !justification) {
      status('Enter a justification before continuing.', true)
      return
    }
    byID('continue').disabled = true
    status('Authorizing this one-time exception…')
    try {
      const override = await chrome.runtime.sendMessage({ type: 'themis.override', attempt_id: response.attempt_id, artifact_id: response.artifact_id, justification })
      await proceed(override)
    } catch {
      status('The local agent is unavailable. This activity remains blocked or paused.', true)
    } finally {
      byID('continue').disabled = false
    }
  }
}

async function handleResponse(response) {
  const action = response?.decision?.action
  if (action === 'allow' || action === 'observe') {
    await proceed(response)
    return
  }
  if (action === 'warn') {
    showAsk(response)
    status(downloadID === null ? 'Choose Cancel or Continue anyway. Cancelling does not contact the destination.' : 'Choose Cancel or Continue anyway. The download remains paused while you decide.')
    return
  }
  const failClosed = response?.navigation_gate?.failure_mode === 'fail_closed'
  blocked(action === 'block' ? 'Activity blocked' : 'Destination check unavailable', action === 'block' ? 'A signed Themis policy blocked this activity.' : failClosed ? 'The local verdict service is unavailable and the signed policy requires fail-closed enforcement.' : 'The local policy service did not return a usable decision.')
  if (action !== 'block' && !failClosed && downloadID === null) {
    await proceed({ decision: { action: 'allow' } })
    return
  }
  status(response?.reason_code || 'Activity stopped by Themis.', true)
}

async function initializeDownload(id) {
  const record = await chrome.runtime.sendMessage({ type: 'themis.download.pending', download_id: id })
  if (!record) {
    blocked('Download decision unavailable', 'The pending decision expired or the download is no longer paused.')
    status('No download was resumed.', true)
    return
  }
  downloadID = id
  destination = normalizeNavigationURL(record.url)
  byID('host').textContent = `${new URL(destination).hostname} · ${record.file_extension || 'unknown file type'}`
  window.history.replaceState(null, '', window.location.pathname)
  await handleResponse(record.response)
}

async function initializeNavigation() {
  const encoded = window.location.hash.slice(1)
  const context = encoded ? { url: encoded } : await chrome.runtime.sendMessage({ type: 'themis.navigation.current' })
  destination = normalizeNavigationURL(context?.url)
  byID('host').textContent = new URL(destination).hostname
  window.history.replaceState(null, '', window.location.pathname)
  let response
  try {
    response = await chrome.runtime.sendMessage({ type: 'themis.navigation.evaluate', url: destination })
  } catch {
    response = { status: 'unavailable', reason_code: 'agent_unavailable' }
  }
  pending = response
  await handleResponse(response)
}

async function initialize() {
  try {
    const download = new URLSearchParams(window.location.search).get('download')
    const requestedDownload = download === null ? null : Number(download)
    if (requestedDownload !== null && Number.isInteger(requestedDownload) && requestedDownload >= 0) await initializeDownload(requestedDownload)
    else await initializeNavigation()
  } catch {
    blocked('Invalid request', 'The requested destination or download decision is not valid.')
    status('No destination request or download was allowed.', true)
  }
}

byID('cancel').onclick = () => {
  if (downloadID !== null) {
    void chrome.runtime.sendMessage({ type: 'themis.download.cancel', download_id: downloadID }).then(() => {
      blocked('Download cancelled', 'You cancelled this controlled exception. The paused download was cancelled.')
      status('You can close this page.')
    })
    return
  }
  pending = null
  blocked('Navigation cancelled', 'You cancelled this controlled exception. The destination was not contacted.')
  status('You can close this tab or navigate elsewhere.')
}
void initialize()
