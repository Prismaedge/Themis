import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const rules = fs.readFileSync(new URL('../src/BrowserPolicyRules.tsx', import.meta.url), 'utf8')
const model = fs.readFileSync(new URL('../server/channel_policies.mjs', import.meta.url), 'utf8')
const types = fs.readFileSync(new URL('../src/types.ts', import.meta.url), 'utf8')
const draftModel = fs.readFileSync(new URL('../src/browserPolicyDraft.ts', import.meta.url), 'utf8')

test('HKID bulk Ask rule is enabled with four matches and simple confirmation', () => {
  assert.match(model, /id: 'hkid-bulk-ask'/)
  assert.match(model, /name: 'HKID bulk submission confirmation'/)
  assert.match(model, /data_type_ids: \['presidio-hkid'\]/)
  assert.match(model, /minimum_match_count: 4/)
  assert.match(model, /enabled: true, action: 'warn'/)
  assert.match(model, /override_reason_required: false/)
  assert.match(model, /minimum_agent_version: '0\.1\.24'/)
})

test('DLP editor exposes match thresholds and configurable Ask justification', () => {
  assert.match(rules, /Minimum matched findings/)
  assert.match(rules, /type="number"/)
  assert.match(rules, /min=\{1\}/)
  assert.match(rules, /max=\{1000\}/)
  assert.match(rules, /Use 4 to require more than three valid matches/)
  assert.match(rules, /Require justification before continuing/)
  assert.match(draftModel, /override_reason_required: draft\.override_reason_required/)
  assert.match(draftModel, /minimum_match_count: capability === 'dlp'/)
  assert.match(types, /minimum_match_count: number/)
  assert.match(types, /match_count\?: number/)
})
