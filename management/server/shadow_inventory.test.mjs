import assert from 'node:assert/strict'
import test from 'node:test'
import { shadowInventory } from './shadow_inventory.mjs'

const recent = new Date().toISOString()
const event = (provider, shadow, extra = {}) => ({
  endpoint_id: 'WIN-1', occurred_at: recent,
  decision: {
    session_id: extra.session || 's1', transport: extra.transport || 'http',
    attribution: { provider, shadow_ai: shadow, channel: extra.channel || 'web_or_api', evidence: extra.evidence || 'destination', identity_source: extra.identity_source, service_name: extra.service_name, confidence: extra.confidence || 0.85 },
  },
})

test('Shadow inventory groups unapproved providers and preserves MCP identity', () => {
  const records = shadowInventory({ events: [
    event('Perplexity', true),
    event('Perplexity', true, { session: 's2' }),
    event('MCP Service', true, { service_name: 'vendor-tools', channel: 'mcp', transport: 'mcp', identity_source: 'mcp_verified_identity', confidence: 0.95 }),
    event('Unclassified', false),
    event('OpenAI', false),
  ] })
  assert.equal(records.length, 2)
  const mcp = records.find((record) => record.provider === 'MCP Service')
  assert.equal(mcp.service_name, 'vendor-tools')
  assert.equal(mcp.identification, 'verified')
  assert.equal(mcp.confidence, 0.95)
  const provider = records.find((record) => record.provider === 'Perplexity')
  assert.equal(provider.events, 2)
  assert.equal(provider.sessions, 2)
  assert.equal(provider.identification, 'identified')
})
