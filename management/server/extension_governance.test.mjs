import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { createChannelPolicy } from './channel_policies.mjs'
import { extensionGovernance } from './extension_governance.mjs'

test('extension governance returns public package health and Themis-only rules', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-extension-governance-data-'))
  const sourceDir = await mkdtemp(path.join(tmpdir(), 'themis-extension-governance-source-'))
  await mkdir(path.join(sourceDir, 'dist'), { recursive: true })
  await writeFile(path.join(sourceDir, 'manifest.json'), JSON.stringify({ manifest_version: 3, name: 'Synthetic Themis governance test', version: '0.1.1', background: { service_worker: 'dist/service-worker.js' }, content_scripts: [{ js: ['dist/content.js'] }] }))
  for (const name of ['service-worker.js', 'content.js', 'pdf.worker.mjs']) await writeFile(path.join(sourceDir, 'dist', name), '// synthetic governance fixture\n')
  const previous = { data: process.env.THEMIS_DATA_DIR, source: process.env.THEMIS_BROWSER_SENSOR_SOURCE_DIR }
  process.env.THEMIS_DATA_DIR = dataDir
  process.env.THEMIS_BROWSER_SENSOR_SOURCE_DIR = sourceDir
  t.after(async () => {
    if (previous.data === undefined) delete process.env.THEMIS_DATA_DIR
    else process.env.THEMIS_DATA_DIR = previous.data
    if (previous.source === undefined) delete process.env.THEMIS_BROWSER_SENSOR_SOURCE_DIR
    else process.env.THEMIS_BROWSER_SENSOR_SOURCE_DIR = previous.source
    await Promise.all([dataDir, sourceDir].map((item) => rm(item, { recursive: true, force: true })))
  })
  const observation = (endpoint, version, occurredAt, reason = 'ok') => ({ endpoint_id: endpoint, endpoint_user: `DOMAIN\\${endpoint}`, occurred_at: occurredAt, decision: { browser_evidence: { extension_version: version, reason_code: reason } } })
  const store = { events: [
    observation('WIN-1', '0.1.0', '2026-12-16T01:00:00.000Z'),
    observation('WIN-1', '0.1.1', '2026-12-16T02:00:00.000Z'),
    observation('WIN-2', '0.1.1', '2026-12-16T03:00:00.000Z', 'approved_resubmit'),
  ] }
  createChannelPolicy(store, { name: 'Disable sensor', channel: 'browser_extension', rule_type: 'extensions', event_type: 'extension', action: 'block', enabled: true, activity_actions: ['connect'], extension_ids: ['lgcmhecfokmbihbepahpgjkjgdhkddfk'], extension_stores: ['local'], extension_permissions: ['nativeMessaging'] })
  createChannelPolicy(store, { name: 'Unrelated prompt rule', channel: 'browser_prompt', action: 'audit', enabled: true })
  const governance = await extensionGovernance(store)
  assert.match(governance.package.id, /^[a-p]{32}$/)
  assert.equal(governance.package.version, '0.1.1')
  assert.match(governance.package.sha256, /^[a-f0-9]{64}$/)
  assert.deepEqual(governance.package.install_modes, ['manual_unpacked', 'managed_crx'])
  assert.equal(governance.summary.endpoints_observed, 2)
  assert.equal(governance.summary.observations, 3)
  assert.deepEqual(governance.summary.versions, [{ version: '0.1.0', count: 1 }, { version: '0.1.1', count: 2 }])
  assert.deepEqual(governance.endpoints.find((item) => item.endpoint_id === 'WIN-1').extension_versions, ['0.1.1'])
  assert.equal(governance.endpoints.find((item) => item.endpoint_id === 'WIN-2').reason_code, 'approved_resubmit')
  assert.equal(governance.rules.length, 1)
  assert.equal(governance.rules[0].channel, 'browser_extension')
  const serialized = JSON.stringify(governance)
  assert.doesNotMatch(serialized, /PRIVATE KEY|crxPath|manifestPath|privateKey/)
})
