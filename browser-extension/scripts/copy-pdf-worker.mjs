import { copyFileSync, mkdirSync } from 'node:fs'

mkdirSync(new URL('../dist', import.meta.url), { recursive: true })
copyFileSync(
  new URL('../node_modules/pdfjs-dist/legacy/build/pdf.worker.mjs', import.meta.url),
  new URL('../dist/pdf.worker.mjs', import.meta.url),
)
