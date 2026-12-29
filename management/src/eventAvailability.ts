import type { ChannelPolicy, Endpoint, FieldAvailability, ThemisEvent } from './types'
import { eventURLLabelMessage, selectEventURLLabel } from './urlLabel.ts'

export type AvailabilityState = 'present' | 'observed_none' | 'not_applicable' | 'not_collected' | 'not_inspected' | 'disabled_by_policy' | 'redacted' | 'pending' | 'unavailable' | 'abstained' | 'stale' | 'conflict' | 'legacy_unavailable'

export interface EventDetailField {
  id: string
  label: string
  value: string
  state: AvailabilityState
  reason?: string
  source?: string
  secondary?: string
  observedAt?: string
}

export interface EventDetailModel {
  fields: EventDetailField[]
  coverage: string
  emptyFindings: string
}

type RuleNamePolicy = Pick<ChannelPolicy, 'id' | 'name' | 'signed_policy_ids'>

function currentRuleName(ruleID: string, policies: RuleNamePolicy[]): string {
  return policies.find((policy) => policy.id === ruleID || policy.signed_policy_ids?.includes(ruleID))?.name || ''
}

function detail(id: string, label: string, value: string, state: AvailabilityState = 'present', extra: Partial<EventDetailField> = {}): EventDetailField {
  return { id, label, value, state, ...extra }
}

function inventoryObservation(endpoint?: Endpoint) {
  const observedAt = endpoint?.last_heartbeat || endpoint?.last_seen || undefined
  return { observedAt, stale: !observedAt }
}

function metadataFor(event: ThemisEvent, id: string): FieldAvailability | undefined {
  const aliases: Record<string, string> = { detector: 'decision.findings', 'data-types': 'data.types', browser: 'browser.family', 'semantic-analysis': 'analysis.intent', 'ip-address': 'network.source.ip' }
  return event.field_meta?.[id] || event.field_meta?.[aliases[id]]
}

function availabilityValue(state: FieldAvailability['state'], fieldID: string, fallback: string): string {
  if (state === 'not_applicable') return 'Not applicable'
  if (state === 'not_collected') return 'Not collected'
  if (state === 'not_inspected') return 'Not inspected'
  if (state === 'disabled_by_policy') return 'Disabled by policy'
  if (state === 'redacted') return 'Redacted for privacy'
  if (state === 'pending') return 'Pending'
  if (state === 'unavailable') return 'Unavailable'
  if (state === 'abstained') return fieldID === 'semantic-analysis' ? 'Unknown intent — model abstained' : 'Model abstained'
  if (state === 'stale') return 'Last known value'
  if (state === 'conflict') return 'Conflicting evidence'
  if (state === 'legacy_unavailable') return 'Not recorded in event schema v1'
  if (state === 'observed_none') return fieldID === 'data-types' ? 'No sensitive data detected' : 'No security findings detected'
  return fallback
}

function v2AnalysisDetail(event: ThemisEvent): EventDetailField | undefined {
  const analysis = event.analysis
  if (!analysis || analysis.status === 'not_requested') return undefined
  const extra = { source: 'semantic analysis', observedAt: analysis.latest_evaluated_at }
  if (analysis.status === 'pending') return detail('semantic-analysis', 'Semantic Analysis', 'Analysis pending', 'pending', { ...extra, reason: 'analysis_pending' })
  if (analysis.status === 'timeout') return detail('semantic-analysis', 'Semantic Analysis', 'Analysis timed out', 'unavailable', { ...extra, reason: 'analysis_timeout' })
  if (analysis.status === 'failed' || analysis.status === 'cancelled') return detail('semantic-analysis', 'Semantic Analysis', 'Analysis unavailable', 'unavailable', { ...extra, reason: 'analysis_unavailable' })
  if (analysis.status === 'abstained') return detail('semantic-analysis', 'Semantic Analysis', 'Unknown intent — model abstained', 'abstained', { ...extra, reason: 'model_abstained' })
  if (analysis.status === 'stale' || analysis.status === 'superseded') return detail('semantic-analysis', 'Semantic Analysis', 'Last known analysis', 'stale', { ...extra, reason: `analysis_${analysis.status}` })
  return detail('semantic-analysis', 'Semantic Analysis', 'Analysis completed without recorded intent', 'legacy_unavailable', { ...extra, reason: 'analysis_result_not_recorded' })
}

export function eventDetailModel(event: ThemisEvent, endpoint?: Endpoint, policies: RuleNamePolicy[] = []): EventDetailModel {
  const decision = event.decision
  const findings = decision.findings || []
  const inspected = decision.coverage.content_inspected
  const browser = decision.browser_evidence
  const inventory = inventoryObservation(endpoint)
  if (inventory.observedAt && Date.parse(inventory.observedAt) < Date.parse(event.occurred_at)) inventory.stale = true
  const inventoryExtra = { source: 'endpoint inventory', observedAt: inventory.observedAt, ...(inventory.stale ? { reason: 'heartbeat_older_than_event' } : {}) }
  const detectorValues = [...new Set(findings.map((finding) => finding.rule_id || finding.kind).filter(Boolean))]
  const detectorNames = detectorValues.map((ruleID) => currentRuleName(ruleID, policies))
  const categories = [...new Set(findings.flatMap((finding) => finding.data_categories || []))]

  let detector: EventDetailField
  if (detectorValues.length) {
    const hasCurrentName = detectorNames.some(Boolean)
    detector = detail('detector', 'Rule / Detector', detectorValues.map((ruleID, index) => detectorNames[index] || ruleID).join(', '), 'present', hasCurrentName ? {
      secondary: `Rule ID${detectorValues.length > 1 ? 's' : ''}: ${detectorValues.join(', ')}`,
      source: 'current policy name',
    } : {})
  }
  else if (!inspected) detector = detail('detector', 'Rule / Detector', 'Not inspected', 'not_inspected', { reason: 'content_not_inspected' })
  else detector = detail('detector', 'Rule / Detector', 'No security findings detected', 'observed_none', { reason: 'no_security_findings_detected' })

  let dataTypes: EventDetailField
  if (categories.length) dataTypes = detail('data-types', 'Data Types', categories.join(', '))
  else if (!inspected) dataTypes = detail('data-types', 'Data Types', 'Not inspected', 'not_inspected', { reason: 'content_not_inspected' })
  else if (findings.length) dataTypes = detail('data-types', 'Data Types', `No data categories recorded for ${findings.length} finding(s)`, 'legacy_unavailable', { reason: 'data_categories_not_recorded' })
  else dataTypes = detail('data-types', 'Data Types', 'No sensitive data detected', 'observed_none', { reason: 'no_sensitive_data_detected' })

  let clientVersion: EventDetailField
  if (browser?.extension_version) clientVersion = detail('client-version', 'Client Version', `Browser extension ${browser.extension_version}`, 'present', { source: 'browser sensor', observedAt: browser.captured_at })
  else if (event.browser_context?.extension_version) clientVersion = detail('client-version', 'Client Version', `Browser extension ${event.browser_context.extension_version}`, 'present', { source: 'browser context', observedAt: event.occurred_at })
  else if (decision.sensor?.version) clientVersion = detail('client-version', 'Client Version', `${decision.sensor.name} ${decision.sensor.version}`, 'present', { source: 'endpoint sensor' })
  else if (event.endpoint_context?.agent_version) clientVersion = detail('client-version', 'Client Version', `Agent ${event.endpoint_context.agent_version}`, 'present', { source: 'event producer', observedAt: event.occurred_at })
  else if (endpoint?.version) clientVersion = detail('client-version', 'Client Version', `Agent ${endpoint.version}`, inventory.stale ? 'stale' : 'present', inventoryExtra)
  else clientVersion = detail('client-version', 'Client Version', 'Not recorded in event or endpoint inventory', 'unavailable', { reason: 'client_version_not_recorded' })

  let semantic: EventDetailField
  const analysisState = v2AnalysisDetail(event)
  if (decision.intent?.abstained) semantic = detail('semantic-analysis', 'Semantic Analysis', 'Unknown intent — model abstained', 'abstained', { reason: 'model_abstained', source: decision.intent.model_version || 'semantic model', observedAt: decision.intent.evaluated_at })
  else if (decision.intent) semantic = detail('semantic-analysis', 'Semantic Analysis', `${decision.intent.label} · ${decision.intent.origin} · ${Math.round(decision.intent.confidence * 100)}%`, 'present', { source: decision.intent.model_version || 'declared intent metadata', observedAt: decision.intent.evaluated_at })
  else if (analysisState) semantic = analysisState
  else if (!inspected) semantic = detail('semantic-analysis', 'Semantic Analysis', 'Not requested', 'not_collected', { reason: 'analysis_not_requested' })
  else semantic = detail('semantic-analysis', 'Semantic Analysis', 'Not recorded in this event', 'legacy_unavailable', { reason: 'analysis_result_not_recorded' })

  const browserDetail = event.browser_context?.family
    ? detail('browser', 'Browser', `${event.browser_context.family}${event.browser_context.version ? ` ${event.browser_context.version}` : ''}`, 'present', { source: 'browser context', observedAt: event.occurred_at })
    : decision.sensor?.browser_family
      ? detail('browser', 'Browser', `${decision.sensor.browser_family}${decision.sensor.browser_version ? ` ${decision.sensor.browser_version}` : ''}`, 'present', { source: 'browser sensor', observedAt: event.occurred_at })
      : browser
        ? detail('browser', 'Browser', 'Browser observation attached; name not recorded', 'legacy_unavailable', { reason: 'browser_family_not_recorded', source: 'browser sensor', observedAt: browser.captured_at })
        : detail('browser', 'Browser', 'Not applicable', 'not_applicable', { reason: 'browser_observation_absent' })
  const osDetail = event.endpoint_context?.os?.name
    ? detail('os-version', 'OS Version', `${event.endpoint_context.os.name}${event.endpoint_context.os.version ? ` ${event.endpoint_context.os.version}` : ''}`, 'present', { source: 'event producer', observedAt: event.occurred_at })
    : endpoint?.os
      ? detail('os-version', 'OS Version', endpoint.os, inventory.stale ? 'stale' : 'present', inventoryExtra)
      : detail('os-version', 'OS Version', 'Endpoint OS not available', 'unavailable', { reason: 'endpoint_inventory_unavailable' })

  const ipAddressDetail = endpoint?.ip_addresses?.length
    ? detail('ip-address', 'IP Address', endpoint.ip_addresses.join(', '), inventory.stale ? 'stale' : 'present', inventoryExtra)
    : detail('ip-address', 'IP Address', 'Not recorded in event schema v1', 'legacy_unavailable', { reason: 'security_event_v1' })

  const selectedURLLabel = selectEventURLLabel(event)
  const urlLabelDetail = selectedURLLabel.ids.length && selectedURLLabel.state === 'present'
    ? detail('url-label', 'URL Label', selectedURLLabel.ids.join(', '), 'present', { source: selectedURLLabel.source, observedAt: selectedURLLabel.observedAt })
    : detail('url-label', 'URL Label', eventURLLabelMessage(selectedURLLabel, 'Not recorded in this event'), selectedURLLabel.state, {
      reason: selectedURLLabel.reason, source: selectedURLLabel.source, observedAt: selectedURLLabel.observedAt,
    })

  const fields = [
    detail('event-id', 'Event ID', event.event_id),
    detail('time', 'Time', new Date(event.occurred_at).toLocaleString()),
    detail('user', 'User', event.endpoint_user || event.endpoint_id),
    detail('endpoint', 'Endpoint', event.endpoint_id),
    detail('provider', 'Application / Provider', decision.attribution.provider),
    detail('resource', 'Resource', decision.host || decision.attribution.service_name || decision.attribution.provider),
    detail('channel', 'Channel', decision.attribution.channel),
    urlLabelDetail,
    detector,
    dataTypes,
    browserDetail,
    osDetail,
    clientVersion,
    ipAddressDetail,
    detail('transport', 'Transport', decision.transport),
    detail('direction', 'Direction', decision.direction),
    detail('session', 'Session', decision.session_id),
    detail('attribution-confidence', 'Provider attribution confidence', `${Math.round(decision.attribution.confidence * 100)}%`, 'present', { source: decision.attribution.evidence }),
    semantic,
  ]

  return {
    fields: fields.map((field) => {
      const meta = metadataFor(event, field.id)
      if (!meta || meta.state === 'present') return field
      return {
        ...field,
        value: availabilityValue(meta.state, field.id, field.value),
        state: meta.state,
        reason: meta.reason || field.reason,
        source: meta.source || field.source,
        observedAt: meta.observed_at || field.observedAt,
      }
    }),
    coverage: `Policy outcome: ${decision.verdict}. Mediated: ${decision.coverage.mediated}. Content inspected: ${inspected}. Attribution evidence: ${decision.attribution.evidence}.`,
    emptyFindings: inspected ? 'No security findings detected in the inspected content.' : 'No content inspection performed; no metadata findings.',
  }
}
