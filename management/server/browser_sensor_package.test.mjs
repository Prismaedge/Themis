import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureBrowserSensorPackage, packageLayout } from './browser_sensor_package.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))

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


test('navigation and secure browsing resources are included in the CRX layout', async () => {
  const sourceDir = path.resolve(directory, '../../browser-extension')
  const { files, manifest } = await packageLayout(sourceDir)
  for (const relative of ['navigation-gate.html', 'navigation-gate.css', 'dist/navigation-gate.js', 'dist/secure-browsing-content.js', 'dist/search-reputation-content.js']) {
    assert.ok(files.includes(relative), `${relative} is missing from package layout`)
    assert.ok((await readFile(path.join(sourceDir, relative))).length > 0, `${relative} is empty`)
  }
  const declared = manifest.web_accessible_resources.flatMap((item) => item.resources)
  for (const relative of declared) assert.ok(files.includes(relative), `${relative} is declared but not packaged`)
})


test('Management Docker image includes navigation gate root resources', async () => {
  const dockerfile = await readFile(path.resolve(directory, '../../deploy/management.Dockerfile'), 'utf8')
  for (const relative of ['navigation-gate.html', 'navigation-gate.css']) {
    assert.ok(dockerfile.includes(`/browser-extension/${relative}`), `${relative} is missing from the Management image build`)
  }
})


test('every declared extension icon exists and is included in the package layout', async () => {
  const sourceDir = path.resolve(directory, '../../browser-extension')
  const { files } = await packageLayout(sourceDir)
  for (const relative of ['assets/icon-16.png', 'assets/icon-32.png', 'assets/icon-48.png', 'assets/icon-128.png']) {
    assert.ok(files.includes(relative), `${relative} is missing from package layout`)
    const content = await readFile(path.join(sourceDir, relative))
    assert.ok(content.length > 0, `${relative} is empty`)
  }
})
