let historyCache = { store: null, revision: -1, value: null }

function isInvestigationEvent(event) {
  if (event.decision.verdict === 'block' || event.decision.verdict === 'redact') return true
  return event.decision.findings.some((finding) => finding.kind !== 'analyzer_unavailable' && (finding.severity === 'high' || finding.severity === 'critical') && (finding.confidence === undefined || finding.confidence >= 0.5))
}

function incidentView(event) {
  const finding = event.decision.findings[0]
  const observed = event.decision.verdict === 'allow'
  const titles = {
    prompt_injection: 'Prompt injection', tool_poison: 'MCP tool poisoning', pii: 'PII exposure',
    credential_harvest: 'Credential harvesting', data_exfiltration: 'Data exfiltration', secret_or_dlp: 'Secret egress',
  }
  const baseTitle = finding?.kind === 'pii' && !observed ? 'PII redacted before delivery' : `${titles[finding?.kind] || 'Security finding'} ${observed ? 'observed' : 'blocked'}`
  return {
    id: `INC-${event.event_id.replace('evt-', '').padStart(4, '0')}`,
    event_id: event.event_id,
    title: baseTitle,
    provider: event.decision.attribution.provider,
    endpoint_id: event.endpoint_id,
    severity: finding?.severity || 'high',
    status: 'open',
    occurred_at: event.occurred_at,
    session_id: event.decision.session_id,
    kind: finding?.kind || 'security',
    attack_techniques: [...new Set(event.decision.findings.flatMap((item) => (item.attack_mappings || []).map((mapping) => mapping.technique_id).filter(Boolean)))].sort(),
  }
}

function incidentHistory(store, revision) {
  if (historyCache.store !== store || historyCache.revision !== revision) {
    const resolved = new Map((store.resolved_incidents || []).map((incident) => [incident.event_id, incident]))
    const value = store.events.filter(isInvestigationEvent).map(incidentView)
      .map((incident) => resolved.get(incident.event_id) || incident)
      .sort((left, right) => right.occurred_at.localeCompare(left.occurred_at))
    historyCache = { store, revision, value }
  }
  return historyCache.value
}

export function incidentPage(store, { status = 'open', query = '', page = 1, pageSize = 50 } = {}, revision = 0) {
  if (!['open', 'resolved', 'all'].includes(status)) throw new Error('status must be open, resolved, or all')
  const safeQuery = String(query || '').trim().toLowerCase().slice(0, 200)
  const safePageSize = Math.max(10, Math.min(100, Number.isInteger(pageSize) ? pageSize : 50))
  const filtered = incidentHistory(store, revision).filter((incident) => (status === 'all' || incident.status === status)
    && (!safeQuery || JSON.stringify(incident).toLowerCase().includes(safeQuery)))
  const total = filtered.length
  const totalPages = Math.max(1, Math.ceil(total / safePageSize))
  const currentPage = Math.max(1, Math.min(Number.isInteger(page) && page > 0 ? page : 1, totalPages))
  const items = filtered.slice((currentPage - 1) * safePageSize, currentPage * safePageSize)
  return { items, total, page: currentPage, page_size: safePageSize, total_pages: totalPages, status, query: safeQuery }
}
