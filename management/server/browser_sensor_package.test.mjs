import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { ensureBrowserSensorPackage } from './browser_sensor_package.mjs'

test('CRX package identity and digest remain stable', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-package-'))
  process.env.THEMIS_DATA_DIR = dataDir
  process.env.THEMIS_BROWSER_SENSOR_CODEBASE = 'http://127.0.0.1:8787/browser-sensor/themis-browser-sensor.crx'
  t.after(async () => { await rm(dataDir, { recursive: true, force: true }) })
  const first = await ensureBrowserSensorPackage()
  const second = await ensureBrowserSensorPackage()
  assert.match(first.id, /^[a-p]{32}$/)
  assert.equal(first.id, second.id)
  assert.equal(first.sha256, second.sha256)
  assert.equal(first.privateKey, undefined)
  assert.equal(Object.hasOwn(first, 'privateKeyPem'), false)
  const crx = await readFile(first.crxPath)
  assert.equal(createHash('sha256').update(crx).digest('hex'), first.sha256)
  const update = await readFile(first.manifestPath, 'utf8')
  assert.match(update, /themis-browser-sensor\.crx/)
  assert.ok(update.includes(`appid="${first.id}"`) || update.includes(`appid='${first.id}'`))
  assert.ok(update.includes(`version="${first.version}"`) || update.includes(`version='${first.version}'`))
})
