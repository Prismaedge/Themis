const riskyCategories = new Set(['phishing', 'malicious', 'malware', 'low_reputation', 'risky', 'suspicious'])

export function riskyVerdictCategory(verdict) {
  if (verdict?.status !== 'verified') return ''
  return (verdict.categories || []).map((category) => String(category).toLowerCase()).find((category) => riskyCategories.has(category)) || ''
}

function markResult(anchor, verdict) {
  const category = riskyVerdictCategory(verdict)
  if (!category || anchor.querySelector('[data-themis-reputation]')) return
  const badge = document.createElement('span')
  badge.dataset.themisReputation = category
  badge.textContent = `Themis: ${category.replaceAll('_', ' ')}`
  badge.title = `Verified by ${verdict.provider || 'the configured reputation provider'}`
  badge.style.cssText = 'display:inline-block;margin-left:8px;padding:2px 6px;border:1px solid #d97706;border-radius:5px;color:#92400e;background:#fffbeb;font:11px system-ui,sans-serif;font-weight:600'
  anchor.append(badge)
}

export function startSearchReputation() {
  let active = true
  let count = 0
  const seen = new Set()
  const inspect = async (anchor) => {
    if (!active || count >= 12 || seen.has(anchor)) return
    seen.add(anchor)
    let destination
    try {
      const parsed = new URL(anchor.href)
      if (!['http:', 'https:'].includes(parsed.protocol)) return
      parsed.hash = ''
      destination = parsed.toString()
    } catch { return }
    count += 1
    try {
      const response = await chrome.runtime.sendMessage({ type: 'themis.navigation.evaluate', url: destination, capability: 'search_reputation' })
      markResult(anchor, response?.url_verdict)
    } catch { /* no verdict means no reputation claim */ }
  }
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) if (entry.isIntersecting) void inspect(entry.target)
  }, { rootMargin: '150px' })
  chrome.runtime.sendMessage({ type: 'themis.secure.config' }).then((response) => {
    if (response?.secure_browsing?.search_reputation !== true) {
      active = false
      observer.disconnect()
      return
    }
    document.querySelectorAll('a[href]').forEach((anchor) => observer.observe(anchor))
  }).catch(() => { active = false; observer.disconnect() })
  return { inspect, stop: () => { active = false; observer.disconnect() } }
}

if (typeof document !== 'undefined' && typeof chrome !== 'undefined' && typeof IntersectionObserver !== 'undefined') startSearchReputation()
