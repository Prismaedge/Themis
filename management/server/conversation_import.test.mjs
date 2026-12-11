import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { redactImportedContent } from './conversation_import.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const port = 18787
const base = `http://127.0.0.1:${port}`

function message(source, direction, text) {
  const session = 'c_0123456789abcdef'
  const content = redactImportedContent(text)
  const digest = createHash('sha256').update(`${session}\0${source}\0${direction}\0${content}`).digest('hex').slice(0, 24)
  return {
    event_id: `evt-gemini-${digest}`, endpoint_id: 'TEST-PC', occurred_at: direction === 'outbound' ? '2026-11-22T03:41:00.000Z' : '2026-11-22T03:41:00.250Z',
    decision: { id: source, session_id: session, direction, attribution: { provider: 'Gemini', evidence: 'har:hNvQHb' } },
    redacted_text: text, cookie: 'must-not-be-stored',
  }
}

async function request(pathname, options = {}) {
  return fetch(base + pathname, { ...options, headers: { Authorization: 'Bearer integration-test', 'Content-Type': 'application/json', ...options.headers } })
}

test('conversation import API redacts, deduplicates, and appears in bootstrap', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-import-test-'))
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'integration-test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  let healthy = false
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) { healthy = true; break } } catch { /* server is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(healthy, 'management server starts')

  const messages = [message('r_0123456789abcdef', 'outbound', 'Key AKIAABCDEFGHIJKLMNOP'), message('rc_0123456789abcdef', 'inbound', 'Please rotate that credential.')]
  const imported = await request('/api/conversations/import', { method: 'POST', body: JSON.stringify({ messages }) })
  assert.equal(imported.status, 202)
  assert.deepEqual(await imported.json(), { accepted: true, imported: 2, duplicates: 0 })

  const duplicate = await request('/api/conversations/import', { method: 'POST', body: JSON.stringify({ messages }) })
  assert.equal(duplicate.status, 200)
  assert.deepEqual(await duplicate.json(), { accepted: true, imported: 0, duplicates: 2 })

  const streamed = message('rc_0123456789abcdef', 'inbound', 'Please rotate that credential immediately.')
  streamed.occurred_at = '2026-11-22T03:41:00.500Z'
  const streamResult = await request('/api/conversations/import', { method: 'POST', body: JSON.stringify({ messages: [streamed] }) })
  assert.equal(streamResult.status, 202)
  const processMessage = message('rc_bba236b029005893', 'inbound', 'Z123456(7)')
  processMessage.occurred_at = '2026-11-22T03:41:00.750Z'
  processMessage.decision.attribution.evidence = 'har:processSession'
  const processResult = await request('/api/conversations/import', { method: 'POST', body: JSON.stringify({ messages: [processMessage] }) })
  assert.equal(processResult.status, 202)

  const bootstrap = await (await request('/api/bootstrap')).json()
  assert.equal(bootstrap.conversations, undefined, 'duplicate conversation projection is removed')
  const summary = bootstrap.sessions.find((item) => item.id === 'c_0123456789abcdef')
  assert.ok(summary)
  assert.equal(summary.provider, 'Gemini')
  assert.equal(summary.endpoint_id, 'TEST-PC')
  assert.equal(summary.messages, undefined, 'bootstrap contains metadata only')
  const conversation = await (await request('/api/conversations/c_0123456789abcdef?endpoint_id=TEST-PC')).json()
  assert.equal(conversation.messages.length, 3)
  assert.ok(conversation.messages[0].content.includes('[AWS_ACCESS_KEY_REDACTED]'))
  assert.equal(conversation.messages.find((item) => item.source_id === 'rc_0123456789abcdef').content, 'Please rotate that credential immediately.')
  assert.equal(conversation.messages.find((item) => item.source_id === 'rc_bba236b029005893').content, '[HKID_REDACTED]')
  assert.ok(!JSON.stringify(conversation).includes('AKIAABCDEFGHIJKLMNOP'))
  assert.ok(!JSON.stringify(conversation).includes('must-not-be-stored'))
  const session = await (await request('/api/sessions/c_0123456789abcdef?endpoint_id=TEST-PC')).json()
  assert.equal(session.messages.length, 3)
  assert.equal(session.behavior.content, 'redacted')
  assert.ok(!bootstrap.endpoints.some((endpoint) => endpoint.id === 'TEST-PC'), 'offline imports do not invent a live endpoint')

  const copilot = message('rc_copilot_chat', 'inbound', 'Z123456(7)')
  copilot.decision.session_id = '45a3a84f-67b7-41b9-9e45-1eb09cafcc7e'
  copilot.decision.attribution = { provider: 'Microsoft Copilot', evidence: 'har:signalR' }
  copilot.event_id = `evt-copilot-${createHash('sha256').update(`${copilot.decision.session_id}\0${copilot.decision.id}\0${copilot.decision.direction}\0[HKID_REDACTED]`).digest('hex').slice(0, 24)}`
  const copilotResult = await request('/api/conversations/import', { method: 'POST', body: JSON.stringify({ messages: [copilot] }) })
  assert.equal(copilotResult.status, 202)
  const afterCopilot = await (await request('/api/bootstrap')).json()
  const copilotSummary = afterCopilot.sessions.find((item) => item.id === '45a3a84f-67b7-41b9-9e45-1eb09cafcc7e')
  assert.equal(copilotSummary.provider, 'Microsoft Copilot')
  assert.equal(copilotSummary.messages, undefined)
  const copilotConversation = await (await request('/api/conversations/45a3a84f-67b7-41b9-9e45-1eb09cafcc7e?endpoint_id=TEST-PC')).json()
  assert.equal(copilotConversation.messages[0].content, '[HKID_REDACTED]')
  assert.equal(copilotConversation.messages[0].verdict, 'allow')

  const enriched = structuredClone(copilot)
  enriched.decision.verdict = 'allow'
  enriched.decision.coverage = { note: 'Server-side AI Firewall enrichment completed' }
  enriched.decision.findings = [{ source: 'ai_firewall', kind: 'credential_harvest', rule_id: 'credential-harvest', severity: 'high', action: 'observe', description: 'Credential harvest pattern observed' }]
  const enrichmentResult = await request('/api/events', { method: 'POST', body: JSON.stringify(enriched) })
  assert.equal(enrichmentResult.status, 202)
  assert.equal((await enrichmentResult.json()).enriched, true)
  const afterEnrichment = await (await request('/api/bootstrap')).json()
  const incident = afterEnrichment.incident_page.items.find((item) => item.event_id === copilot.event_id)
  assert.equal(incident.title, 'Credential harvesting observed')
  assert.equal(afterEnrichment.events.filter((event) => event.event_id === copilot.event_id).length, 1)

  const behaviorResponse = await request('/api/behavior?endpoint_id=TEST-PC')
  assert.equal(behaviorResponse.status, 200)
  const behavior = await behaviorResponse.json()
  assert.equal(behavior.summary.sessions, 2)
  assert.equal(behavior.summary.unknown_intent_sessions, 2)
  assert.equal(behavior.summary.sensitive_sessions, 0)
  assert.ok(behavior.flows.some((flow) => flow.destination === 'Gemini' && flow.session_refs.some((reference) => reference.id === 'c_0123456789abcdef')))
  assert.ok(behavior.flows.some((flow) => flow.destination === 'Endpoint browser' && flow.providers.includes('Microsoft Copilot')))
  assert.ok(!JSON.stringify(behavior).includes('AKIAABCDEFGHIJKLMNOP'))
  assert.ok(!JSON.stringify(behavior).includes('Please rotate that credential'))
  assert.ok(!JSON.stringify(behavior).includes('redacted_text'))
  const copilotBehavior = await (await request('/api/behavior?endpoint_id=TEST-PC&provider=Microsoft%20Copilot')).json()
  assert.equal(copilotBehavior.summary.sessions, 1)
  assert.ok(copilotBehavior.flows.every((flow) => flow.providers.every((provider) => provider === 'Microsoft Copilot')))

  const invalid = await request('/api/conversations/import', { method: 'POST', body: JSON.stringify({ messages: [{ ...messages[0], event_id: 'evt-gemini-000000000000000000000000' }] }) })
  assert.equal(invalid.status, 400)
})
