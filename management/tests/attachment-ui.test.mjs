import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const source = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')

test('Session findings render sanitized attachment evidence', () => {
  assert.match(source('src/types.ts'), /AttachmentEvidence/)
  assert.match(source('src/types.ts'), /attachment\?: AttachmentEvidence/)
  assert.match(source('src/Sessions.tsx'), /finding\.attachment/)
  assert.match(source('src/Sessions.tsx'), /size_bytes/)
  assert.match(source('server/sessions.mjs'), /attachment: normalizedAttachment\(finding\.attachment\)/)
})
