import type { ChannelPolicy, ThemisEvent } from './types'
import { eventURLLabelMessage, selectEventURLLabel } from './urlLabel.ts'
import catalog from '../server/url_category_catalog.json' with { type: 'json' }

const categoryLabels = new Map(catalog.map((item) => [item.id, item.label]))

export function browserEventMetadata(event: ThemisEvent, policies: ChannelPolicy[]) {
  const findings = event.decision.findings
  const browser = event.decision.browser_evidence
  const capability = findings.some((finding) => finding.kind === 'web_access') || event.decision.attribution.channel === 'web_access' ? 'Access Control'
    : findings.some((finding) => ['phishing', 'phishing_protection', 'password_reuse', 'malicious_site'].includes(finding.kind)) ? 'Secure Browsing'
      : browser || findings.some((finding) => ['secret_or_dlp', 'pii', 'activity_policy', 'attachment'].includes(finding.kind)) ? 'DLP' : 'Other activity'
  const eventType = browser ? browser.action === 'paste' ? 'Paste' : browser.artifact_kind === 'prompt' ? 'Prompt' : browser.action === 'download' ? 'File Download' : 'File Upload'
    : event.decision.sensor?.event_type || (capability === 'Access Control' ? 'Access' : event.decision.transport.toUpperCase())
  const ruleIDs = findings.map((finding) => finding.rule_id).filter((value): value is string => Boolean(value))
  const matchedPolicy = policies.find((policy) => ruleIDs.includes(policy.id) || policy.signed_policy_ids?.some((id) => ruleIDs.includes(id)))
  const ruleName = matchedPolicy?.name || ruleIDs.join(', ') || 'Not exported'
  const dataTypes = [...new Set(findings.flatMap((finding) => finding.data_categories || []))]
  const resource = event.decision.host || event.decision.attribution.service_name || event.decision.attribution.provider
  const description = event.decision.verdict === 'block' ? `Prevented by ${matchedPolicy?.name || ruleIDs[0] || 'policy'}.`
    : findings.length === 0 && capability === 'DLP' ? 'Allowed because no configured data type matched.'
      : `${event.decision.verdict === 'redact' ? 'Redacted' : 'Allowed'} with ${findings.length} finding(s); coverage ${browser?.coverage || (event.decision.coverage.content_inspected ? 'full' : 'metadata')}.`
  const selectedURLLabel = selectEventURLLabel(event)
  const urlLabelIDs = selectedURLLabel.ids
  const urlLabels = urlLabelIDs.map((id) => categoryLabels.get(id) || id)
  const urlLabel = urlLabels.length ? urlLabels.join(', ') : eventURLLabelMessage(selectedURLLabel, 'Not exported')
  return { capability, eventType, ruleName, dataTypes, resource, description, user: event.endpoint_user || event.endpoint_id, action: event.decision.verdict, urlLabel, urlLabels, urlLabelIDs }
}
