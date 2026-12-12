import * as pdfjs from 'pdfjs-dist/legacy/build/pdf.mjs'

if (globalThis.chrome?.runtime?.getURL) {
  pdfjs.GlobalWorkerOptions.workerSrc = chrome.runtime.getURL('dist/pdf.worker.mjs')
}

const maxInspectionTextBytes = 512 * 1024

export async function extractPdfText(bytes) {
  const task = pdfjs.getDocument({ data: bytes, isEvalSupported: false, useWorkerFetch: false, disableAutoFetch: true, disableStream: true })
  try {
    const document = await task.promise
    const encoder = new TextEncoder()
    const pages = []
    let size = 0
    for (let pageNumber = 1; pageNumber <= document.numPages; pageNumber += 1) {
      const page = await document.getPage(pageNumber)
      const content = await page.getTextContent()
      const text = content.items.map((item) => item.str).join(' ')
      size += encoder.encode(text).length + 1
      if (size > maxInspectionTextBytes) throw new Error('over_budget')
      pages.push(text)
      page.cleanup()
    }
    const text = pages.join('\n')
    if (!text.trim()) throw new Error('unsupported')
    return text
  } finally {
    await task.destroy()
  }
}
