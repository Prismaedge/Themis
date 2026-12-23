import { readFileSync } from 'node:fs'
import { isIP } from 'node:net'

const catalog = JSON.parse(readFileSync(new URL('./url_category_catalog.json', import.meta.url), 'utf8'))
const canonical = new Set(catalog.map((item) => item.id))
const maximumCSVBytes = 1024 * 1024
const maximumCSVRows = 1000

export function normalizeReviewedDestination(raw, allowInternal = false) {
  if (typeof raw !== 'string' || raw.length > 2048) throw new Error('invalid destination URL')
  const parsed = new URL(raw.trim())
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('destination requires HTTP(S) without credentials')
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  const ip = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
  if (!host || isIP(ip)) throw new Error('IP-literal destinations are not supported')
  if (!allowInternal && !host.includes('.')) throw new Error('internal single-label hosts require explicit approval')
  for (const label of host.split('.')) if (!/^[a-z0-9-]{1,63}$/.test(label) || label.startsWith('-') || label.endsWith('-')) throw new Error('invalid destination hostname')
  return { host, url_scope: 'host' }
}

export function canonicalReviewedCategories(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) throw new Error('1–16 categories are required')
  const result = []
  for (const item of value) {
    if (typeof item !== 'string' || item.length > 64) throw new Error('category is not canonical')
    const category = item.trim().toLowerCase()
    if (!canonical.has(category)) throw new Error(`category is not canonical: ${category}`)
    if (['unknown', 'uncategorized'].includes(category)) throw new Error(`${category} is not reviewable`)
    if (!result.includes(category)) result.push(category)
  }
  return result
}

export function normalizeReviewedComment(value) {
  if (value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 500 || /[\x00\r\n]/.test(value)) throw new Error('invalid review comment')
  return value.trim()
}

function rowsFromCSV(text) {
  const rows = []
  let row = [], field = '', quoted = false
  const pushRow = () => { row.push(field); if (row.some((item) => item.trim())) rows.push(row); row = []; field = '' }
  for (let index = 0; index < text.length; index++) {
    const character = text[index]
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') { field += '"'; index++ }
      else if (character === '"') quoted = false
      else if (character === '\r' || character === '\n') throw new Error('multiline CSV fields are not supported')
      else field += character
    } else if (character === '"' && field === '') quoted = true
    else if (character === '"') throw new Error('invalid CSV quote')
    else if (character === ',') { row.push(field); field = '' }
    else if (character === '\n') pushRow()
    else if (character !== '\r') field += character
  }
  if (quoted) throw new Error('unterminated CSV quote')
  if (field || row.length) pushRow()
  return rows
}

export function parseReviewedCSV(content) {
  if (typeof content !== 'string' || Buffer.byteLength(content, 'utf8') > maximumCSVBytes) throw new Error('CSV import exceeds 1 MiB')
  const rows = rowsFromCSV(content.replace(/^\uFEFF/, ''))
  if (!rows.length || rows.length - 1 > maximumCSVRows) throw new Error('CSV requires 1–1000 data rows')
  const header = rows[0].map((item) => item.trim().toLowerCase())
  const urlColumn = header.indexOf('url'), categoriesColumn = Math.max(header.indexOf('categories'), header.indexOf('category')), commentColumn = header.indexOf('comment')
  if (urlColumn < 0 || categoriesColumn < 0) throw new Error('CSV requires url and categories columns')
  return rows.slice(1).map((values, index) => {
    const row = index + 2
    try {
      return {
        row,
        url: (values[urlColumn] || '').trim(),
        categories: canonicalReviewedCategories((values[categoriesColumn] || '').split('|').map((item) => item.trim()).filter(Boolean)),
        comment: normalizeReviewedComment(commentColumn >= 0 ? values[commentColumn] : ''),
      }
    } catch (error) { throw Object.assign(new Error(`row ${row}: ${error.message}`), { row }) }
  })
}
