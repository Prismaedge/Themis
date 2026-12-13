import { useMemo, useState } from 'react'
import { AlertTriangle, ArrowRight, Ban, CheckCircle2, Download, FileWarning, Globe2, KeyRound, LockKeyhole, ShieldCheck, Upload, UserCheck } from 'lucide-react'
import type { api } from './api'
import type { ChannelPolicy, ThemisEvent } from './types'

type Section = 'access' | 'browsing' | 'dlp' | 'events'
type UpdatePolicy = (id: string, patch: Parameters<typeof api.updateChannelPolicy>[1]) => Promise<void>

const sections: { id: Section; label: string; icon: typeof Globe2 }[] = [
  { id: 'access', label: 'Access Control', icon: Globe2 },
  { id: 'browsing', label: 'Secure Browsing', icon: ShieldCheck },
  { id: 'dlp', label: 'Data Loss Prevention', icon: LockKeyhole },
  { id: 'events', label: 'Events', icon: ArrowRight },
]

function scenario(event: ThemisEvent): Exclude<Section, 'events'> | 'activity' {
  const findings = event.decision.findings
  if (findings.some((finding) => finding.kind === 'web_access')) return 'access'
  if (findings.some((finding) => ['phishing', 'phishing_protection', 'password_reuse', 'malicious_site'].includes(finding.kind))) return 'browsing'
  if (findings.some((finding) => ['secret_or_dlp', 'pii', 'activity_policy', 'attachment'].includes(finding.kind))) return 'dlp'
  return 'activity'
}

function ScenarioCard({ title, description, status, icon: Icon, children }: {
  title: string; description: string; status: string; icon: typeof Globe2; children?: React.ReactNode
}) {
  return <article className="rounded-xl border border-slate-800 bg-[#0b1721] p-5">
    <div className="flex items-start justify-between gap-4"><div className="flex items-start gap-3"><div className="grid size-10 shrink-0 place-items-center rounded-lg bg-teal-300/10 text-teal-200"><Icon size={19}/></div><div><h3 className="text-sm font-semibold text-slate-100">{title}</h3><p className="mt-2 text-xs leading-5 text-slate-500">{description}</p></div></div><span className="shrink-0 rounded-full bg-slate-800 px-2.5 py-1 text-[10px] uppercase tracking-wider text-slate-400">{status}</span></div>
    {children && <div className="mt-5">{children}</div>}
  </article>
}

function EventTable({ events, onEvent }: { events: ThemisEvent[]; onEvent: (event: ThemisEvent) => void }) {
  return <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[900px] text-left text-sm"><thead><tr className="bg-[#0b1721] text-[11px] uppercase tracking-wider text-slate-500"><th className="px-4 py-3 font-medium">Time</th><th className="px-3 py-3 font-medium">Scenario</th><th className="px-3 py-3 font-medium">Endpoint / provider</th><th className="px-3 py-3 font-medium">Decision</th><th className="px-3 py-3 font-medium">Rules</th><th className="px-4 py-3 text-right font-medium">Detail</th></tr></thead><tbody>{events.map((event) => {
    const type = scenario(event)
    return <tr key={event.event_id} className="border-t border-slate-800/70"><td className="px-4 py-3 text-xs text-slate-400">{new Date(event.occurred_at).toLocaleString()}</td><td className="px-3 py-3"><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-300">{type === 'dlp' ? 'DLP' : type === 'browsing' ? 'Secure browsing' : type === 'access' ? 'Access control' : 'Activity'}</span></td><td className="px-3 py-3"><div className="text-slate-200">{event.endpoint_id}</div><div className="mt-1 text-xs text-slate-500">{event.decision.attribution.provider}</div></td><td className="px-3 py-3"><span className={event.decision.verdict === 'allow' ? 'text-teal-200' : 'text-red-200'}>{event.decision.verdict}</span></td><td className="max-w-72 px-3 py-3 text-xs text-slate-400">{event.decision.findings.map((finding) => finding.rule_id || finding.kind).join(', ') || 'No finding'}</td><td className="px-4 py-3 text-right"><button type="button" onClick={() => onEvent(event)} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-teal-200 hover:bg-teal-300/10">Open evidence</button></td></tr>
  })}</tbody></table>{!events.length && <div className="p-10 text-center text-sm text-slate-500">No events match this filter.</div>}</div>
}

export function WebSecurityConsole({ policies, events, query, onUpdate, onEvent }: {
  policies: ChannelPolicy[]; events: ThemisEvent[]; query: string; onUpdate: UpdatePolicy; onEvent: (event: ThemisEvent) => void
}) {
  const [section, setSection] = useState<Section>('access')
  const [eventFilter, setEventFilter] = useState('all')
  const [pending, setPending] = useState('')
  const [error, setError] = useState('')
  const upload = policies.find((policy) => policy.id === 'browser-uploads')
  const web = policies.find((policy) => policy.id === 'web-access')
  const downloads = policies.find((policy) => policy.id === 'browser-downloads')
  const accessRules = policies.filter((policy) => policy.channel === 'web_access')
  const dlpRules = policies.filter((policy) => ['browser_upload', 'browser_download', 'browser_prompt'].includes(policy.channel))
  const visibleEvents = useMemo(() => events.filter((event) => {
    if (eventFilter !== 'all' && scenario(event) !== eventFilter) return false
    const needle = query.trim().toLowerCase()
    if (!needle) return true
    return `${event.event_id} ${event.endpoint_id} ${event.decision.attribution.provider} ${event.decision.findings.map((finding) => `${finding.kind} ${finding.rule_id}`).join(' ')}`.toLowerCase().includes(needle)
  }).slice(0, 100), [events, eventFilter, query])

  const update = async (id: string, patch: Parameters<UpdatePolicy>[1]) => {
    setPending(id); setError('')
    try { await onUpdate(id, patch) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Policy update failed') } finally { setPending('') }
  }
  const uploadAction = (action: 'warn' | 'block') => {
    if (!upload) return
    void update(upload.id, { enabled: true, action, warning_text: 'Sensitive content may be leaving the approved boundary.', override_allowed: true, override_reason_required: true })
  }

  return <div className="space-y-5">
    <div className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-[#09141d] p-2" role="tablist" aria-label="Browser Security console">{sections.map(({ id, label, icon: Icon }) => <button key={id} type="button" role="tab" aria-selected={section === id} onClick={() => setSection(id)} className={`flex min-h-11 items-center gap-2 rounded-lg px-4 text-sm ${section === id ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400 hover:bg-slate-800/60'}`}><Icon size={16}/>{label}</button>)}</div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}

    {section === 'access' && <div className="grid gap-4 xl:grid-cols-2">
      <ScenarioCard title="Ask Before Access" description="Controlled exception with justification for a restricted destination." status="Exception API ready" icon={UserCheck}><p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs leading-5 text-amber-200">The local endpoint offers expiring, policy-bound controlled exceptions with hashed justification. A navigation adapter is still required to display an interactive browser prompt.</p></ScenarioCard>
      <ScenarioCard title="Block High-Risk Destinations" description="Strict destination enforcement for mediated HTTP flows." status={web?.enabled && web.action === 'block' ? 'Blocking' : 'Configured rule required'} icon={Ban}><p className="text-xs leading-5 text-slate-500">{accessRules.length} signed access rule(s). Category/reputation-based gambling, phishing, and unknown-site classification requires a verdict provider.</p>{web && <button type="button" disabled={!web.destinations.length || pending === web.id} title={!web.destinations.length ? 'Configure at least one destination before enabling a block rule.' : ''} onClick={() => void update(web.id, { enabled: true, action: 'block', activity_actions: ['connect'] })} className="mt-3 min-h-10 rounded-lg border border-red-300/30 px-3 text-xs font-medium text-red-200 disabled:cursor-not-allowed disabled:opacity-40">{web.destinations.length ? 'Enable destination block' : 'Configure destinations first'}</button>}</ScenarioCard>
    </div>}

    {section === 'browsing' && <div className="grid gap-4 xl:grid-cols-2">
      <ScenarioCard title="Password Reuse — Ask" description="Password-field metadata on a non-approved destination; password content must never leave the endpoint." status="Decision API ready" icon={KeyRound}><p className="text-xs leading-5 text-slate-500">The endpoint accepts password-field submission metadata and rejects password content. A browser password-field sensor is still required; approved destinations use ordered Off exceptions.</p></ScenarioCard>
      <ScenarioCard title="Prevent Phishing Site Access" description="Real-time prevention requires a verified phishing or malicious-site verdict." status="Decision API ready" icon={ShieldCheck}><p className="text-xs leading-5 text-slate-500">The endpoint enforces supplied phishing/malicious verdict categories. A verified reputation provider is still required; ordinary URL rules are not relabeled as phishing analysis.</p></ScenarioCard>
    </div>}

    {section === 'dlp' && <div className="space-y-4"><div className="grid gap-4 xl:grid-cols-2">
      <ScenarioCard title="Ask about Sensitive Data Upload" description="Hold a supported browser upload and require a policy-bound user decision." status={upload?.enabled && upload.action === 'warn' ? 'Ask enabled' : 'Available'} icon={Upload}><button type="button" disabled={!upload || pending === upload.id} onClick={() => uploadAction('warn')} className="min-h-10 rounded-lg border border-amber-300/30 px-3 text-xs font-medium text-amber-200 disabled:opacity-40">Enable Ask with justification</button></ScenarioCard>
      <ScenarioCard title="Prevent Confidential Data Upload" description="Block supported browser uploads when signed DLP rules match." status={upload?.enabled && upload.action === 'block' ? 'Prevent enabled' : 'Available'} icon={FileWarning}><button type="button" disabled={!upload || pending === upload.id} onClick={() => uploadAction('block')} className="min-h-10 rounded-lg border border-red-300/30 px-3 text-xs font-medium text-red-200 disabled:opacity-40">Enable Prevent</button></ScenarioCard>
    </div><div className="rounded-xl border border-slate-800 p-5"><h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><CheckCircle2 size={17} className="text-teal-300"/>Signed DLP rule coverage</h3><div className="mt-4 grid gap-3 md:grid-cols-3">{dlpRules.map((policy) => <div key={policy.id} className="rounded-lg border border-slate-800 bg-[#0b1721] p-4"><div className="text-sm text-slate-200">{policy.name}</div><div className="mt-2 text-xs uppercase tracking-wider text-slate-500">{policy.channel.replaceAll('_', ' ')} · {policy.enabled ? policy.action : 'disabled'}</div>{policy.file_extensions.length > 0 && <div className="mt-3 text-xs text-slate-400">Types: {policy.file_extensions.join(', ')}</div>}</div>)}</div><p className="mt-4 text-xs leading-5 text-slate-500"><Download size={14} className="mr-1 inline"/>{downloads?.file_extensions.length ? `Download metadata rules: ${downloads.file_extensions.join(', ')}` : 'Download rules apply only to mediated or explicitly submitted activity.'}</p></div></div>}

    {section === 'events' && <div className="space-y-4"><div className="flex flex-wrap items-center gap-2"><span className="mr-2 text-xs uppercase tracking-wider text-slate-500">Event filtering</span>{[['all', 'All'], ['access', 'Access Control'], ['browsing', 'Secure Browsing'], ['dlp', 'DLP'], ['activity', 'Other activity']].map(([value, label]) => <button key={value} type="button" onClick={() => setEventFilter(value)} className={`min-h-10 rounded-lg border px-3 text-xs ${eventFilter === value ? 'border-teal-300/40 bg-teal-300/10 text-teal-200' : 'border-slate-700 text-slate-400'}`}>{label}</button>)}</div><EventTable events={visibleEvents} onEvent={onEvent}/><p className="flex items-start gap-2 text-xs leading-5 text-slate-500"><AlertTriangle size={15} className="mt-0.5 shrink-0"/>Events show the most recent Management bootstrap window. Detailed evidence retains redacted findings only; matched secrets and raw prompt content are not displayed.</p></div>}
  </div>
}
