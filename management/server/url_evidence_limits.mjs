export const DEFAULT_EVIDENCE_MAX_HTML_BYTES = 1048576
export const MIN_EVIDENCE_MAX_HTML_BYTES = 262144
export const MAX_EVIDENCE_MAX_HTML_BYTES = 2097152

export function normalizeEvidenceHTMLLimit(value = DEFAULT_EVIDENCE_MAX_HTML_BYTES) {
  if (!Number.isInteger(value) || value < MIN_EVIDENCE_MAX_HTML_BYTES || value > MAX_EVIDENCE_MAX_HTML_BYTES) throw new Error('evidence_max_html_bytes must be an integer from 262144 to 2097152')
  return value
}
