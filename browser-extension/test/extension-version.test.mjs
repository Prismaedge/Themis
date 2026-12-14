import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

test('native evidence uses the packaged extension manifest version', async () => {
  const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'))
  const worker = await readFile(new URL('../src/service-worker.js', import.meta.url), 'utf8')
  assert.match(worker, /const extensionVersion = chrome\.runtime\.getManifest\(\)\.version/)
  assert.doesNotMatch(worker, /const extensionVersion = ['"]\d+\.\d+\.\d+['"]/)
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/)
})
