export function shouldReplaceIntent(current, candidate) {
  if (!candidate || typeof candidate !== 'object' || typeof candidate.label !== 'string' || !candidate.label.trim()) return false
  if (!current) return true
  if (current.origin === 'declared') return false
  if (candidate.origin === 'declared') return true
  const currentTime = Date.parse(current.evaluated_at || '') || 0
  const candidateTime = Date.parse(candidate.evaluated_at || '') || 0
  return candidateTime > currentTime
}
