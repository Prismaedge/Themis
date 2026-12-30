import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const source = (name) => readFile(new URL(`../${name}`, import.meta.url), 'utf8')

test('Settings expose SIC relay, persistent cache, and managed UT1/phishing sources', async () => {
  const panel = await source('src/UrlVerdictSettings.tsx')
  for (const marker of ['Central URL category and reputation', 'Enable centralized lookups through Management SIC', 'Endpoint cache retention (days)', 'Allow stale cached verdicts on provider failure', 'UT1 and Phishing.Database sources', 'Apply central feed configuration', 'Imported source status']) assert.ok(panel.includes(marker), `missing ${marker}`)
  const settings = await source('src/AIUrlReview.tsx')
  assert.match(settings, /<UrlVerdictSettings/)
  const app = await source('src/App.tsx')
  assert.match(app, /urlVerdictSettings=\{data\.url_verdict_settings\}/)
  const api = await source('src/api.ts')
  for (const route of ['/api/url-verdict/settings', '/api/url-verdict/provider/status', '/api/url-verdict/provider/config']) assert.ok(api.includes(route), `missing API ${route}`)
  const server = await source('server/index.mjs')
  assert.match(server, /\/api\/url-verdict\/lookup/)
  assert.match(server, /sharedEndpointAuthorized\(req, res, store, url\)/)
})
