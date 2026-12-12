import test from 'node:test'
import assert from 'node:assert/strict'
import { buildConversations } from './conversations.mjs'

function event(id, endpoint, session, source, at, text) {
  return { event_id: id, endpoint_id: endpoint, occurred_at: at, redacted_text: text,
    decision: { id: source, session_id: session, verdict: 'allow', direction: 'inbound', attribution: { provider: 'Microsoft Copilot' } } }
}

test('conversations exclude connection telemetry, isolate endpoints, and retain the newest streamed snapshot', () => {
  const records = buildConversations([
    event('connect', 'PC-1', 'session-1', 'connect', '2026-01-01T00:00:00Z', ''),
    event('partial', 'PC-1', 'session-1', 'response-1', '2026-01-01T00:00:01Z', 'Partial'),
    event('latest', 'PC-1', 'session-1', 'response-1', '2026-01-01T00:00:02Z', 'Complete redacted response'),
    event('other', 'PC-2', 'session-1', 'response-2', '2026-01-01T00:00:03Z', 'Other endpoint'),
  ])
  assert.equal(records.length, 2)
  const first = records.find((item) => item.endpoint_id === 'PC-1')
  assert.equal(first.messages.length, 1)
  assert.equal(first.messages[0].content, 'Complete redacted response')
  assert.ok(!JSON.stringify(first).includes('messageIndex'))
})
