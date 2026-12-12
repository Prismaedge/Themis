import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { extractPdfText } from '../src/pdf-text.js'

test('text-bearing PDF returns local extracted text', async () => {
  const data = await readFile(new URL('../fixtures/text-bearing.pdf', import.meta.url))
  assert.match(await extractPdfText(new Uint8Array(data)), /synthetic PDF marker/)
})

test('image-only PDF is unsupported rather than clean', async () => {
  const data = await readFile(new URL('../fixtures/image-only.pdf', import.meta.url))
  await assert.rejects(extractPdfText(new Uint8Array(data)), /unsupported/)
})
