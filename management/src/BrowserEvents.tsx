import { useState } from 'react'
import { Download, FilterX } from 'lucide-react'
import type { ChannelPolicy, ThemisEvent } from './types'

function metadata(event: ThemisEvent, policies: ChannelPolicy[]) {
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
  return { capability, eventType, ruleName, dataTypes, resource, description, user: event.endpoint_user || event.endpoint_id, action: event.decision.verdict }
}

function csvCell(value: string) { return `"${value.replaceAll('"', '""')}"` }

export function BrowserEvents({ events, policies, query, onEvent }: {
  events: ThemisEvent[]; policies: ChannelPolicy[]; query: string; onEvent: (event: ThemisEvent) => void
}) {
  const [capability, setCapability] = useState('all')
  const [eventType, setEventType] = useState('all')
  const [action, setAction] = useState('all')
  const [user, setUser] = useState('')
  const [resource, setResource] = useState('')
  const [rule, setRule] = useState('')
  const [dataType, setDataType] = useState('all')
  const [timeRange, setTimeRange] = useState('24h')
  const [referenceTime, setReferenceTime] = useState(() => Date.now())
  const rows = events.map((event) => ({ event, meta: metadata(event, policies) }))
  const eventTypes = [...new Set(rows.map((row) => row.meta.eventType))]
  const dataTypes = [...new Set(rows.flatMap((row) => row.meta.dataTypes))]
  const cutoff = timeRange === 'all' ? 0 : referenceTime - ({ '1h': 3600000, '24h': 86400000, '7d': 604800000 })[timeRange]!
  const needle = query.trim().toLowerCase()
  const visible = rows.filter(({ event, meta }) => {
    if (Date.parse(event.occurred_at) < cutoff) return false
    if (capability !== 'all' && meta.capability !== capability) return false
    if (eventType !== 'all' && meta.eventType !== eventType) return false
    if (action !== 'all' && meta.action !== action) return false
    if (user.trim() && !meta.user.toLowerCase().includes(user.trim().toLowerCase())) return false
    if (resource.trim() && !meta.resource.toLowerCase().includes(resource.trim().toLowerCase())) return false
    if (rule.trim() && !meta.ruleName.toLowerCase().includes(rule.trim().toLowerCase())) return false
    if (dataType !== 'all' && !meta.dataTypes.includes(dataType)) return false
    if (needle && !`${event.event_id} ${meta.user} ${meta.capability} ${meta.eventType} ${meta.resource} ${meta.description} ${meta.ruleName} ${meta.dataTypes.join(' ')}`.toLowerCase().includes(needle)) return false
    return true
  }).slice(0, 100)
  const reset = () => { setCapability('all'); setEventType('all'); setAction('all'); setUser(''); setResource(''); setRule(''); setDataType('all'); setTimeRange('24h'); setReferenceTime(Date.now()) }
  const exportCSV = () => {
    const lines = [['Time', 'User', 'Capability', 'Event Type', 'Action', 'Resource', 'Description', 'Rule Name', 'Data Types'].map(csvCell).join(',')]
    for (const { event, meta } of visible) lines.push([event.occurred_at, meta.user, meta.capability, meta.eventType, meta.action, meta.resource, meta.description, meta.ruleName, meta.dataTypes.join('; ')].map(csvCell).join(','))
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = `themis-browser-events-${new Date().toISOString().replaceAll(':', '-')}.csv`; anchor.click()
    URL.revokeObjectURL(url)
  }
  const selectClass = 'min-h-10 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs text-slate-300'
  const inputClass = 'min-h-10 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs text-slate-300 placeholder:text-slate-600'

  return <section className="space-y-4" aria-label="Browser Security Events">
    <div className="grid gap-3 rounded-xl border border-slate-800 bg-[#0b1721] p-4 sm:grid-cols-2 xl:grid-cols-4">
      <label className="text-xs text-slate-500">Capability<select value={capability} onChange={(event) => setCapability(event.target.value)} className={`${selectClass} mt-2 w-full`}><option value="all">All capabilities</option>{['Access Control', 'Secure Browsing', 'DLP', 'Other activity'].map((value) => <option key={value}>{value}</option>)}</select></label>
      <label className="text-xs text-slate-500">Event type<select value={eventType} onChange={(event) => setEventType(event.target.value)} className={`${selectClass} mt-2 w-full`}><option value="all">All event types</option>{eventTypes.map((value) => <option key={value}>{value}</option>)}</select></label>
      <label className="text-xs text-slate-500">Action<select value={action} onChange={(event) => setAction(event.target.value)} className={`${selectClass} mt-2 w-full`}><option value="all">All actions</option><option value="allow">Allow</option><option value="block">Block / Prevent</option><option value="redact">Redact</option></select></label>
      <label className="text-xs text-slate-500">Time<select value={timeRange} onChange={(event) => { setTimeRange(event.target.value); setReferenceTime(Date.now()) }} className={`${selectClass} mt-2 w-full`}><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All available events</option></select></label>
      <label className="text-xs text-slate-500">User / endpoint<input value={user} onChange={(event) => setUser(event.target.value)} className={`${inputClass} mt-2 w-full`} placeholder="Filter user"/></label>
      <label className="text-xs text-slate-500">Resource<input value={resource} onChange={(event) => setResource(event.target.value)} className={`${inputClass} mt-2 w-full`} placeholder="Domain, application, provider"/></label>
      <label className="text-xs text-slate-500">Rule Name<input value={rule} onChange={(event) => setRule(event.target.value)} className={`${inputClass} mt-2 w-full`} placeholder="Matched rule or detector"/></label>
      <label className="text-xs text-slate-500">Data Types<select value={dataType} onChange={(event) => setDataType(event.target.value)} className={`${selectClass} mt-2 w-full`}><option value="all">All data types</option>{dataTypes.map((value) => <option key={value}>{value}</option>)}</select></label>
    </div>
    <div className="flex flex-wrap items-center justify-between gap-3"><span className="text-xs text-slate-500">{visible.length} event(s) shown · filters affect display only</span><div className="flex gap-2"><button type="button" onClick={reset} className="flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300"><FilterX size={15}/>Clear filters</button><button type="button" disabled={!visible.length} onClick={exportCSV} className="flex min-h-10 items-center gap-2 rounded-lg border border-teal-300/30 px-3 text-xs text-teal-200 disabled:opacity-40"><Download size={15}/>Export CSV</button></div></div>
    <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[1450px] text-left text-sm"><thead><tr className="bg-[#0b1721] text-[11px] uppercase tracking-wider text-slate-500">{['Time', 'User', 'Capability', 'Event Type', 'Action', 'Resource', 'Description', 'Rule Name', 'Data Types', 'Detail'].map((label) => <th key={label} className="px-3 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{visible.map(({ event, meta }) => <tr key={event.event_id} className="border-t border-slate-800/70"><td className="px-3 py-3 text-xs text-slate-400">{new Date(event.occurred_at).toLocaleString()}</td><td className="px-3 py-3 text-xs text-slate-300">{meta.user}</td><td className="px-3 py-3"><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-300">{meta.capability}</span></td><td className="px-3 py-3 text-xs text-slate-400">{meta.eventType}</td><td className="px-3 py-3 text-xs"><span className={meta.action === 'allow' ? 'text-teal-200' : meta.action === 'block' ? 'text-red-200' : 'text-amber-200'}>{meta.action}</span></td><td className="max-w-52 px-3 py-3 text-xs text-slate-400"><div className="truncate" title={meta.resource}>{meta.resource}</div></td><td className="max-w-72 px-3 py-3 text-xs text-slate-400">{meta.description}</td><td className="max-w-48 px-3 py-3 text-xs text-slate-400">{meta.ruleName}</td><td className="max-w-40 px-3 py-3 text-xs text-slate-400">{meta.dataTypes.join(', ') || '—'}</td><td className="px-3 py-3 text-right"><button type="button" onClick={() => onEvent(event)} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-teal-200 hover:bg-teal-300/10">Open detail</button></td></tr>)}</tbody></table>{!visible.length && <div className="p-10 text-center text-sm text-slate-500">No events match these filters.</div>}</div>
    <p className="text-xs leading-5 text-slate-500">Events use the latest Management bootstrap window and privacy-safe metadata. Rule Name shows Not exported when the endpoint did not include a matched rule identity; raw prompts, matched values, and file contents are never included in CSV export.</p>
  </section>
}
