import test from 'node:test'
import assert from 'node:assert/strict'
import { incidentPage } from './incidents.mjs'

function event(index) {
  const at = new Date(Date.UTC(2026, 0, 1, 0, 0, index)).toISOString()
  return { event_id: `evt-${index}`, endpoint_id: `PC-${index % 2}`, occurred_at: at,
    decision: { id: `source-${index}`, session_id: `session-${index % 3}`, verdict: 'allow', direction: 'outbound', transport: 'http',
      attribution: { provider: index % 2 ? 'Gemini' : 'Microsoft Copilot', evidence: 'decoded', confidence: 1, shadow_ai: false },
      findings: [{ source: 'presidio', kind: 'pii', rule_id: 'PERSON', severity: 'high', action: 'observe', description: 'Metadata only', confidence: 0.91, attack_mappings: [{ framework: 'mitre_attack', technique_id: 'T1048', mapping_origin: 'pipelock_scanner_map' }] }],
      coverage: { mediated: true, content_inspected: true } }, redacted_text: 'must not be included in incident metadata' }
}

test('incident pagination, status filtering, and queries stay bounded', () => {
  const store = { events: Array.from({ length: 120 }, (_, index) => event(index + 1)), resolved_incidents: [] }
  const first = incidentPage(store, { status: 'open', page: 1, pageSize: 50 }, 1)
  assert.equal(first.items.length, 50)
  assert.equal(first.total, 120)
  assert.equal(first.total_pages, 3)
  assert.equal(first.page, 1)
  assert.deepEqual(first.items[0].attack_techniques, ['T1048'])
  assert.equal(incidentPage(store, { status: 'open', query: 'T1048', page: 1, pageSize: 50 }, 1).total, 120)
  const third = incidentPage(store, { status: 'open', page: 3, pageSize: 50 }, 1)
  assert.equal(third.items.length, 20)
  assert.ok(!JSON.stringify(third).includes('must not be included'))
  const copilot = incidentPage(store, { status: 'open', query: 'microsoft', page: 1, pageSize: 25 }, 1)
  assert.equal(copilot.total, 60)
  assert.ok(copilot.items.every((incident) => incident.provider === 'Microsoft Copilot'))

  const incident = first.items[0]
  store.resolved_incidents.push({ ...incident, status: 'resolved', resolved_at: new Date().toISOString() })
  const open = incidentPage(store, { status: 'open', page: 1, pageSize: 50 }, 2)
  assert.equal(open.total, 119)
  const resolved = incidentPage(store, { status: 'resolved', page: 1, pageSize: 50 }, 2)
  assert.equal(resolved.total, 1)
  assert.equal(resolved.items[0].id, incident.id)
  assert.equal(incidentPage(store, { status: 'all', query: incident.id }, 2).items[0].status, 'resolved')
})

test('incident queries validate status and clamp page size', () => {
  const store = { events: [event(1)], resolved_incidents: [] }
  assert.throws(() => incidentPage(store, { status: 'invalid' }), /status/)
  assert.equal(incidentPage(store, { pageSize: 1000 }).page_size, 100)
  assert.equal(incidentPage(store, { pageSize: 1 }).page_size, 10)
})
