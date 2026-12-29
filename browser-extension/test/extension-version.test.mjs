import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

test('Outlook cloud host is included in content capture and PDF worker scopes', async () => {
  const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'))
  const contentMatches = manifest.content_scripts.flatMap((script) => script.matches)
  const resourceMatches = manifest.web_accessible_resources.flatMap((resource) => resource.matches)
  assert.ok(contentMatches.includes('https://outlook.cloud.microsoft/*'))
  assert.ok(resourceMatches.includes('https://outlook.cloud.microsoft/*'))
})

test('paired Browser Sensor release metadata is consistently versioned', async () => {
  const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'))
  const packageJSON = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  const lock = JSON.parse(await readFile(new URL('../package-lock.json', import.meta.url), 'utf8'))
  assert.equal(manifest.version, '0.2.6')
  assert.equal(packageJSON.version, manifest.version)
  assert.equal(lock.version, manifest.version)
  assert.equal(lock.packages[''].version, manifest.version)
})

test('native evidence uses the packaged extension manifest version', async () => {
  const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'))
  const worker = await readFile(new URL('../src/service-worker.js', import.meta.url), 'utf8')
  assert.match(worker, /const extensionVersion = chrome\.runtime\.getManifest\(\)\.version/)
  assert.doesNotMatch(worker, /const extensionVersion = ['"]\d+\.\d+\.\d+['"]/)
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/)
})
