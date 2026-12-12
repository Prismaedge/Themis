import { captureWithProvider } from './provider-adapters.js'
import { emitCaptureEvent } from './capture-events.js'

const provider = document.documentElement.dataset.themisProvider

function report(response) {
  const observation = {
    provider,
    status: response?.status || 'unavailable',
    reason_code: response?.reason_code || 'agent_unavailable',
    decision_action: response?.decision?.action || (response?.status === 'blocked' ? 'block' : ''),
    attempt_id: response?.attempt_id || '',
    artifact_id: response?.artifact_id || '',
  }
  window.__themisObservations ||= []
  window.__themisObservations.push(observation)
  document.documentElement.dataset.themisObservation = `${observation.status}:${observation.reason_code}`
  void fetch('/__result', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(observation),
  }).catch(() => undefined)
}

// Deterministic fixture control: ?themis-warn-answer=allow|cancel with an
// optional &themis-warn-justification=... exercises the warn flow without
// synthetic clicks. This exists only in the fixture bundle, never in the
// production content script.
function fixtureWarnAnswer() {
  try {
    const params = new URLSearchParams(location.search)
    const answer = params.get('themis-warn-answer')
    if (answer !== 'allow' && answer !== 'cancel') return null
    return { proceed: answer === 'allow', justification: params.get('themis-warn-justification') || '' }
  } catch {
    return null
  }
}

// Fixture-only prompt gate control: ?themis-prompt-gate=hold forces the hold
// path; anything else keeps the observe fast path.
function fixturePromptGate() {
  try {
    return { hold: new URLSearchParams(location.search).get('themis-prompt-gate') === 'hold', fail_closed: false }
  } catch {
    return { hold: false, fail_closed: false }
  }
}

if (provider) {
  captureWithProvider(provider, document, (event) => emitCaptureEvent(event, report), report, {
    onWarn: () => Promise.resolve(fixtureWarnAnswer() || { proceed: false, justification: '' }),
    promptGate: fixturePromptGate,
  })
  document.documentElement.dataset.themisReady = 'true'
}
