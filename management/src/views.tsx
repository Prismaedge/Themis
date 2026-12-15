import { useEffect, useState } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ArrowRight, CheckCircle2, Database, Eye, FileKey2, LockKeyhole, Network, Plus, ShieldAlert, ShieldCheck, Siren, Sparkles } from 'lucide-react'
import type { ThemisEvent, BehaviorRisk, Bootstrap, ChannelPolicy, ConnectionProfile, Endpoint, GuardrailModelConfig, GuardrailSettings, Incident, IncidentPage, Policy, PresidioSettings, ShadowAIRecord, View } from './types'
import { Empty, Panel, StatusDot, Time, VerdictBadge } from './components/UI'
import { PresidioAdvancedSettings } from './PresidioSettings'
import { GuardrailModelSettings } from './GuardrailSettings'
import { BrowserSensorSettings } from './BrowserSensorSettings'
import { ChannelPolicySettings } from './ChannelPolicySettings'
import { DlpRuleDialog } from './DlpRuleDialog'
import { api } from './api'

const matches = (value: unknown, query: string) => !query || JSON.stringify(value).toLowerCase().includes(query.toLowerCase())

export function Overview({ data, query, onNavigate, onEvent }: { data: Bootstrap; query: string; onNavigate: (view: View) => void; onEvent: (event: ThemisEvent) => void }) {
  const cards = [
    { label: 'Mediated flows', value: data.metrics.mediated_flows, note: 'Last 24 hours', icon: Network },
    { label: 'Throughput', value: data.metrics.throughput_per_hour, note: 'Flows / hour average', icon: Sparkles },
    { label: 'Open incidents', value: data.metrics.open_incidents, note: `${data.metrics.redactions} redactions applied`, icon: Siren, alert: true },
    { label: 'Shadow AI', value: data.metrics.shadow_ai, note: 'Provider / endpoint pairs', icon: Eye, alert: true },
    { label: 'Numbat DLP findings', value: data.metrics.numbat.dlp_findings, note: `${data.metrics.numbat.events} installed-agent events`, icon: ShieldAlert, alert: true },
    { label: 'High entropy · Numbat', value: data.metrics.numbat.entropy.high, note: `${data.metrics.numbat.agents.join(' · ') || 'No installed-agent source yet'}`, icon: FileKey2, alert: true },
  ]
  const events = data.events.filter((event) => matches(event, query)).slice(0, 8)
  return <div className="space-y-5">
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4 lg:gap-4">
      {cards.map(({ label, value, note, icon: Icon, alert }) => <div key={label} className="rounded-xl border border-slate-700/50 bg-[#0b1721] p-4 md:p-5">
        <div className="flex items-center justify-between"><span className="text-xs font-medium text-slate-400 md:text-sm">{label}</span><Icon size={17} className={alert ? 'text-amber-300' : 'text-teal-300'} /></div>
        <div className="mt-4 text-2xl font-semibold tracking-tight text-slate-50 md:text-3xl">{value}</div><p className="mt-1 text-[11px] text-slate-500 md:text-xs">{note}</p>
      </div>)}
    </div>
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1.7fr)_minmax(280px,0.7fr)]">
      <Panel title="Inspection activity" detail="Mediated traffic and blocked flows · 12-hour window">
        <div className="h-64 px-2 pb-3 pt-5 md:h-72">
          <ResponsiveContainer width="100%" height="100%"><AreaChart data={data.metrics.series} margin={{ top: 8, right: 12, left: -24, bottom: 0 }}>
            <defs><linearGradient id="traffic" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#61d7c7" stopOpacity={0.28}/><stop offset="100%" stopColor="#61d7c7" stopOpacity={0}/></linearGradient></defs>
            <CartesianGrid stroke="#1b303a" strokeDasharray="3 5" vertical={false} /><XAxis dataKey="label" tick={{ fill: '#77909b', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={{ fill: '#77909b', fontSize: 11 }} axisLine={false} tickLine={false} />
            <Tooltip contentStyle={{ background: '#0c1a24', border: '1px solid #29404c', borderRadius: 8, color: '#dce7eb' }} /><Area type="monotone" dataKey="total" name="Mediated flows" stroke="#61d7c7" strokeWidth={2} fill="url(#traffic)" /><Area type="monotone" dataKey="blocked" name="Blocked" stroke="#ef8188" strokeWidth={1.5} fill="transparent" />
          </AreaChart></ResponsiveContainer>
        </div>
      </Panel>
      <Panel title="Protection posture" detail="Live control-plane configuration">
        <div className="space-y-4 p-5">
          {[['Endpoints online', `${data.metrics.protected_endpoints} / ${data.endpoints.length}`], ['Core enforcement', 'Active'], ['Signed rules', 'Verified'], ['Content privacy', 'Central redaction']].map(([label, value]) => <div key={label} className="flex items-center justify-between border-b border-slate-800 pb-3 last:border-0 last:pb-0"><span className="text-sm text-slate-400">{label}</span><span className="text-sm font-medium text-slate-200">{value}</span></div>)}
          <button onClick={() => onNavigate('settings-general')} className="flex min-h-11 w-full items-center justify-center gap-2 rounded-lg bg-teal-300 px-4 py-2 text-sm font-semibold text-[#082023] transition hover:bg-teal-200">Manage detection settings<ArrowRight size={16} /></button>
        </div>
      </Panel>
    </div>
    <Panel title="Latest endpoint events" detail="Select an event to inspect its evidence and attribution" action={<button className="min-h-11 text-sm font-medium text-teal-300 hover:text-teal-200" onClick={() => onNavigate('incidents')}>Review incidents</button>}>
      {events.length ? <div className="overflow-x-auto"><table className="w-full min-w-[700px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500"><th className="px-5 py-3 font-medium">Time</th><th className="px-3 py-3 font-medium">AI provider</th><th className="px-3 py-3 font-medium">Endpoint</th><th className="px-3 py-3 font-medium">Transport</th><th className="px-3 py-3 font-medium">Verdict</th><th className="px-5 py-3 text-right font-medium">Evidence</th></tr></thead><tbody>{events.map((event) => <tr key={event.event_id} onClick={() => onEvent(event)} className="cursor-pointer border-t border-slate-800/70 transition hover:bg-slate-800/35"><td className="px-5 py-3 text-slate-400"><Time value={event.occurred_at}/></td><td className="px-3 py-3 font-medium text-slate-200">{event.decision.attribution.provider}{event.decision.attribution.shadow_ai && <span className="ml-2 text-[10px] uppercase text-amber-300">Shadow</span>}</td><td className="px-3 py-3 text-slate-400">{event.endpoint_id}</td><td className="px-3 py-3 uppercase text-slate-400">{event.decision.transport}</td><td className="px-3 py-3"><VerdictBadge verdict={event.decision.verdict}/></td><td className="px-5 py-3 text-right text-teal-300"><ArrowRight className="ml-auto" size={16}/></td></tr>)}</tbody></table></div> : <Empty>No events match the current search.</Empty>}
    </Panel>
  </div>
}

export function Incidents({ initial, refreshToken, query, onResolve, onSelect }: { initial: IncidentPage; refreshToken: string; query: string; onResolve: (id: string) => void; onSelect: (incident: Incident) => void }) {
  const [filter, setFilter] = useState(initial.status || 'open')
  const [page, setPage] = useState(initial.page || 1)
  const [result, setResult] = useState(initial)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    let active = true
    const load = async () => {
      setLoading(true); setError('')
      try { if (active) setResult(await api.incidents({ status: filter, page, pageSize: 50, query })) }
      catch (cause) { if (active) setError(cause instanceof Error ? cause.message : 'Unable to load incidents') }
      finally { if (active) setLoading(false) }
    }
    void load()
    return () => { active = false }
  }, [filter, page, query, retry, refreshToken])
  const changeFilter = (value: string) => { setFilter(value); setPage(1) }
  const resolve = (id: string) => { onResolve(id); setRetry((value) => value + 1) }
  return <Panel title="Incident queue" detail={`Blocks, redactions, and high-confidence observed findings · ${result.total} matching incidents`} action={<div className="flex rounded-lg border border-slate-700 p-1">{['open', 'resolved', 'all'].map((item) => <button key={item} onClick={() => changeFilter(item)} className={`min-h-9 rounded-md px-3 text-xs capitalize ${filter === item ? 'bg-slate-700 text-slate-100' : 'text-slate-400 hover:text-slate-200'}`}>{item}</button>)}</div>}>
    {error && <div role="alert" className="m-5 rounded-lg border border-red-400/30 bg-red-400/10 p-4 text-sm text-red-200">{error}<button onClick={() => setRetry((value) => value + 1)} className="ml-3 min-h-9 rounded border border-red-300/30 px-3">Retry</button></div>}
    {result.items.length ? <div className={`divide-y divide-slate-800 ${loading ? 'opacity-60' : ''}`}>{result.items.map((incident) => <div key={incident.id} className="flex flex-col gap-4 p-5 md:flex-row md:items-center">
      <button onClick={() => onSelect(incident)} className="flex min-h-11 flex-1 items-center gap-4 text-left"><span className={`grid size-10 shrink-0 place-items-center rounded-lg ${incident.status === 'resolved' ? 'bg-teal-300/10 text-teal-300' : 'bg-red-400/10 text-red-300'}`}>{incident.status === 'resolved' ? <CheckCircle2 size={19}/> : <ShieldAlert size={19}/>}</span><span><span className="block text-sm font-medium text-slate-100">{incident.title}</span><span className="mt-1 block text-xs text-slate-500">{incident.id} · {incident.provider} · {incident.endpoint_id}</span></span></button>
      <div className="flex items-center gap-3 pl-14 md:pl-0"><span className="text-xs text-slate-400"><Time value={incident.occurred_at}/></span>{incident.status === 'open' ? <button onClick={() => resolve(incident.id)} className="min-h-11 rounded-lg border border-slate-600 px-4 text-xs font-medium text-slate-200 hover:border-teal-300/60 hover:text-teal-200">Resolve</button> : <span className="text-xs text-teal-300">Resolved</span>}</div>
    </div>)}</div> : <Empty>{loading ? 'Loading incidents…' : `No ${filter} incidents match this view.`}</Empty>}
    <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-500"><span>Page {result.page} of {result.total_pages} · 50 per page</span><div className="flex gap-2"><button disabled={result.page <= 1 || loading} onClick={() => setPage(result.page - 1)} className="min-h-9 rounded border border-slate-700 px-3 disabled:opacity-40">Previous</button><button disabled={result.page >= result.total_pages || loading} onClick={() => setPage(result.page + 1)} className="min-h-9 rounded border border-slate-700 px-3 disabled:opacity-40">Next</button></div></div>
  </Panel>
}

export function Policies({ policies, channelPolicies, connectionProfiles, presidioSettings, guardrailSettings, browserSensorSettings, onUpdate, onUpdateChannelPolicy, onCreateChannelPolicy, onUpdateProfile, onUpdatePresidio, onUpdateGuardrail, onUpdateBrowserSensor }: { policies: Policy[]; channelPolicies: ChannelPolicy[]; connectionProfiles: ConnectionProfile[]; presidioSettings: PresidioSettings; guardrailSettings: GuardrailSettings; browserSensorSettings: { inspection_failure_mode: 'fail_open' | 'fail_closed'; updated_at: string }; onUpdate: (id: string, patch: Partial<Pick<Policy, 'enabled' | 'action'>>) => void; onUpdateChannelPolicy: (id: string, patch: Parameters<typeof api.updateChannelPolicy>[1]) => Promise<void>; onCreateChannelPolicy: (input: Parameters<typeof api.createChannelPolicy>[0]) => Promise<void>; onUpdateProfile: (id: string, patch: Partial<Pick<ConnectionProfile, 'enabled' | 'inspection_mode' | 'inspection_domains' | 'inspection_urls' | 'bypass_domains' | 'bypass_urls'>>) => void; onUpdatePresidio: (patch: Partial<Pick<PresidioSettings, 'contextual_mode' | 'person_mode' | 'minimum_score' | 'entities'>>) => Promise<void>; onUpdateGuardrail: (patch: Partial<GuardrailModelConfig>) => Promise<void>; onUpdateBrowserSensor: (patch: { inspection_failure_mode: 'fail_open' | 'fail_closed' }) => Promise<void> }) {
  const [section, setSection] = useState<'rules' | 'dictionaries' | 'sensors' | 'profiles' | 'engines'>('rules')
  const [creating, setCreating] = useState(false)
  const sections = [
    ['rules', 'Policy rules', policies.length + channelPolicies.length],
    ['dictionaries', 'Data dictionaries', 5],
    ['sensors', 'Sensors', 4],
    ['profiles', 'Connection profiles', connectionProfiles.length],
    ['engines', 'Detection engines', 2],
  ] as const
  const dictionaries = [
    { name: 'Personal & government identifiers', source: 'Presidio + structured profiler', entities: 'HKID · PERSON · DATE_TIME · LOCATION · EMAIL_ADDRESS · PHONE_NUMBER', detail: 'HKID modulo-11 checksum validation plus contextual PII recognition with per-entity thresholds.' },
    { name: 'Financial data', source: 'Pipelock + Presidio', entities: 'CREDIT_CARD · IBAN · BANK ACCOUNT · SALARY · PAYMENT', detail: 'Luhn-validated cards, banking identifiers, and structured financial columns.' },
    { name: 'Secrets & credentials', source: 'Signed Pipelock rules', entities: 'API KEYS · TOKENS · PRIVATE KEYS · PASSWORDS · HIGH ENTROPY', detail: 'Secret patterns, cryptographic material, and entropy-based corroboration.' },
    { name: 'Healthcare PHI', source: 'Signed healthcare bundle', entities: 'PATIENT · DIAGNOSIS · MEDICAL RECORD · INSURANCE · HEALTH', detail: 'Privacy-safe healthcare findings without exporting matched source values.' },
    { name: 'Corporate information', source: 'Themis data classifications', entities: 'CUSTOMER_DATA · EMPLOYEE_DATA · FINANCIAL_DATA · CONTRACT · PHI', detail: 'Business context for session behavior, policy scope, and incident correlation.' },
  ]
  const sensors = [
    ['Browser sensor', 'Gemini and Copilot prompts, file selection, and drag-and-drop uploads in Chrome and Edge.'],
    ['Central network mediation', 'HTTP, MCP, and WebSocket inspection through the central Pipelock gateway.'],
    ['Native endpoint channels', 'Clipboard, USB, file-access, print, and desktop-application channel policies.'],
    ['Numbat evidence enrichment', 'Installed-agent metadata and entropy observations without raw evidence export.'],
  ]
  return <div className="space-y-5">
    <div className="rounded-xl border border-teal-300/20 bg-teal-300/[0.04] p-5">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
        <div className="flex items-start gap-3"><Database className="mt-1 shrink-0 text-teal-300" size={21}/><div><h2 className="text-sm font-semibold text-slate-100">DLP control center</h2><p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">Build rules from data dictionaries, assign inspection channels, and publish signed controls with freshness and rollback protection.</p><p className="mt-2 text-xs text-slate-500">{channelPolicies.filter((policy) => policy.enabled).length} endpoint rules enabled · {Object.keys(presidioSettings.entities).length} Presidio entity overrides</p></div></div>
        <button onClick={() => setCreating(true)} className="flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] hover:bg-teal-200"><Plus size={17}/>New DLP rule</button>
      </div>
    </div>
    <div role="tablist" aria-label="DLP configuration sections" className="flex gap-1 overflow-x-auto rounded-xl border border-slate-700/50 bg-[#0b1721] p-1.5">
      {sections.map(([id, label, count]) => <button key={id} role="tab" aria-selected={section === id} onClick={() => setSection(id)} className={`flex min-h-11 shrink-0 items-center gap-2 rounded-lg px-4 text-sm transition ${section === id ? 'bg-teal-300/10 font-medium text-teal-200' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'}`}>{label}<span className={`rounded px-1.5 py-0.5 text-[10px] ${section === id ? 'bg-teal-300/10 text-teal-200' : 'bg-slate-800 text-slate-500'}`}>{count}</span></button>)}
    </div>
    <div role="tabpanel" aria-label={sections.find(([id]) => id === section)?.[1]}>
      {section === 'rules' && <div className="space-y-5">
        <Panel title="Network firewall policies" detail="Core gateway, AI guardrail, MCP, redaction, and discovery controls"><div className="divide-y divide-slate-800">{policies.map((policy) => <div key={policy.id} className="grid gap-4 p-5 lg:grid-cols-[minmax(0,1fr)_170px_150px] lg:items-center">
          <div><div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-medium text-slate-100">{policy.name}</h3><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-400">{policy.category}</span></div><p className="mt-2 text-sm leading-6 text-slate-400">{policy.description}</p><p className="mt-1 text-xs text-slate-500">Scope: {policy.scope}</p></div>
          <label className="flex min-h-11 items-center justify-between gap-3 text-sm text-slate-300 lg:justify-center"><span>Enforcement</span><button role="switch" aria-checked={policy.enabled} aria-label={`${policy.name} enabled`} onClick={() => onUpdate(policy.id, { enabled: !policy.enabled })} className={`relative h-7 w-12 rounded-full transition ${policy.enabled ? 'bg-teal-300' : 'bg-slate-700'}`}><span className={`absolute top-1 size-5 rounded-full bg-[#071018] transition-transform ${policy.enabled ? 'translate-x-6' : 'translate-x-1'}`}/></button></label>
          <select aria-label={`${policy.name} action`} disabled={!policy.enabled} value={policy.action} onChange={(event) => onUpdate(policy.id, { action: event.target.value })} className="min-h-11 rounded-lg border border-slate-600 bg-[#0e1d28] px-3 text-sm capitalize text-slate-200 disabled:cursor-not-allowed disabled:opacity-40"><option value="block">Block</option><option value="redact">Redact</option><option value="observe">Observe</option></select>
        </div>)}</div></Panel>
        <ChannelPolicySettings policies={channelPolicies} onUpdate={onUpdateChannelPolicy}/>
      </div>}
      {section === 'dictionaries' && <Panel title="Data dictionaries" detail="Reusable classification groups for DLP rule scope and evidence presentation" action={<button onClick={() => setSection('engines')} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs font-medium text-teal-300 hover:border-teal-300/40">Manage entity thresholds</button>}><div className="grid gap-4 p-5 xl:grid-cols-2">{dictionaries.map((dictionary) => <article key={dictionary.name} className="rounded-xl border border-slate-800 bg-[#0d1b25] p-5"><div className="flex items-start justify-between gap-3"><h3 className="text-sm font-semibold text-slate-100">{dictionary.name}</h3><span className="rounded-full border border-teal-300/20 bg-teal-300/[0.06] px-2 py-1 text-[10px] uppercase tracking-wider text-teal-200">Active</span></div><p className="mt-2 text-xs text-slate-500">{dictionary.source}</p><p className="mt-4 font-mono text-[11px] leading-5 text-slate-400">{dictionary.entities}</p><p className="mt-3 text-xs leading-5 text-slate-400">{dictionary.detail}</p></article>)}</div></Panel>}
      {section === 'sensors' && <div className="space-y-5"><Panel title="Inspection sensors" detail="Collection paths and the controls available for each endpoint channel"><div className="grid gap-4 p-5 md:grid-cols-2">{sensors.map(([name, detail]) => <article key={name} className="rounded-lg border border-slate-800 bg-[#0d1b25] p-4"><div className="flex items-center gap-2"><span className="size-2 rounded-full bg-teal-300"/><h3 className="text-sm font-medium text-slate-100">{name}</h3></div><p className="mt-3 text-xs leading-5 text-slate-400">{detail}</p></article>)}</div></Panel><BrowserSensorSettings settings={browserSensorSettings} onUpdate={onUpdateBrowserSensor}/></div>}
      {section === 'profiles' && <ConnectionProfiles profiles={connectionProfiles} onUpdate={onUpdateProfile}/>}
      {section === 'engines' && <div className="space-y-5"><GuardrailModelSettings key="guardrail-model-settings" settings={guardrailSettings} onUpdate={onUpdateGuardrail}/><PresidioAdvancedSettings key="presidio-advanced-settings" settings={presidioSettings} onUpdate={onUpdatePresidio}/></div>}
    </div>
    {creating && <DlpRuleDialog onClose={() => setCreating(false)} onCreate={async (input) => { await onCreateChannelPolicy(input); setSection('rules') }}/>}
  </div>
}

export function Endpoints({ endpoints, query }: { endpoints: Endpoint[]; query: string }) {
  const visible = endpoints.filter((e) => matches(e, query))
  return <Panel title="Windows endpoint fleet" detail="Coverage is based on mediated evidence, not application installation"><div className="overflow-x-auto"><table className="w-full min-w-[850px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500"><th className="px-5 py-3 font-medium">Endpoint</th><th className="px-3 py-3 font-medium">User</th><th className="px-3 py-3 font-medium">Platform</th><th className="px-3 py-3 font-medium">Policy</th><th className="px-3 py-3 font-medium">Coverage</th><th className="px-3 py-3 font-medium">Status</th><th className="px-5 py-3 text-right font-medium">Last seen</th></tr></thead><tbody>{visible.map((endpoint) => <tr key={endpoint.id} className="border-t border-slate-800/70"><td className="px-5 py-4"><div className="font-medium text-slate-200">{endpoint.hostname}</div><div className="mt-1 text-xs text-slate-500">{endpoint.id} · v{endpoint.version}</div></td><td className="px-3 py-4 text-slate-400">{endpoint.user}</td><td className="px-3 py-4 text-slate-400">{endpoint.os}</td><td className="px-3 py-4 text-slate-300"><div>{endpoint.policy}</div><div className="mt-1 text-xs text-slate-500">{endpoint.trust || 'legacy'} · {endpoint.policy_status || 'unknown'} · {endpoint.compliance || 'unknown'}</div></td><td className="px-3 py-4 text-slate-400">{endpoint.coverage}</td><td className="px-3 py-4 text-slate-300"><StatusDot status={endpoint.status}/></td><td className="px-5 py-4 text-right text-slate-400"><Time value={endpoint.last_seen}/></td></tr>)}</tbody></table></div>{!visible.length && <Empty>No endpoints match the current search.</Empty>}</Panel>
}

export function Behavior({ risks, query }: { risks: BehaviorRisk[]; query: string }) {
  const visible = risks.filter((risk) => matches(risk, query))
  return <Panel title="User and endpoint behavior" detail="Explainable 24-hour risk signals from event metadata; no prompt content is scored"><div className="divide-y divide-slate-800">{visible.map((risk) => <div key={`${risk.endpoint_id}-${risk.provider}`} className="grid gap-4 p-5 lg:grid-cols-[minmax(0,1fr)_120px_180px] lg:items-center">
    <div><div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-medium text-slate-100">{risk.endpoint_user} · {risk.endpoint_id} · {risk.provider}</h3><span className={`rounded px-2 py-1 text-[10px] uppercase ${risk.risk === 'high' ? 'bg-red-400/15 text-red-300' : risk.risk === 'medium' ? 'bg-amber-400/15 text-amber-300' : 'bg-teal-300/10 text-teal-300'}`}>{risk.risk} risk</span></div><p className="mt-2 text-sm leading-6 text-slate-400">{risk.reasons.length ? risk.reasons.join(' · ') : 'No elevated behavior signals'}</p><p className="mt-1 text-xs text-slate-500">Last activity: <Time value={risk.last_seen}/></p></div>
    <div><div className="text-2xl font-semibold text-slate-100">{risk.score}</div><div className="text-xs text-slate-500">Risk score / 100</div></div>
    <div className="text-sm leading-6 text-slate-400">{risk.events} events<br/>{risk.blocked} blocked · {risk.redactions} redacted<br/>{risk.sessions} sessions</div>
  </div>)}{!visible.length && <Empty>No behavior signals match this view.</Empty>}</div></Panel>
}

export function Integrations({ integrations }: { integrations: Bootstrap['integrations'] }) {
  const icons = [ShieldCheck, Siren, LockKeyhole, FileKey2]
  return <div className="space-y-5"><div className="grid gap-4 md:grid-cols-2">{integrations.map((integration, index) => { const Icon = icons[index] || ShieldCheck; return <div key={integration.name} className="rounded-xl border border-slate-700/50 bg-[#0b1721] p-5"><div className="flex items-start justify-between"><span className="grid size-11 place-items-center rounded-lg bg-teal-300/10 text-teal-300"><Icon size={21}/></span><StatusDot status={integration.status}/></div><h2 className="mt-4 text-base font-semibold text-slate-100">{integration.name}</h2><p className="mt-2 text-sm leading-6 text-slate-400">{integration.detail}</p></div>})}</div>
    <Panel title="Decision composition" detail="The central gateway owns mediation; the AI Firewall enriches evidence asynchronously"><div className="grid gap-4 p-5 md:grid-cols-4">{['Mediate traffic', 'Attribute provider', 'Apply rules + AI', 'Export safe evidence'].map((step, index) => <div key={step} className="relative rounded-lg border border-slate-800 bg-[#0d1b25] p-4"><span className="text-xs text-teal-300">0{index + 1}</span><p className="mt-2 text-sm font-medium text-slate-200">{step}</p></div>)}</div><div className="border-t border-slate-800 p-5 text-sm leading-6 text-slate-400">Presidio supplies PII findings and redaction offsets. AI Guardrail returns enforcement findings. AI Firewall receives metadata-only events by default; raw conversation content is never included in evidence.</div></Panel>
  </div>
}

export function ConnectionProfiles({ profiles, onUpdate }: { profiles: ConnectionProfile[]; onUpdate: (id: string, patch: Partial<Pick<ConnectionProfile, 'enabled' | 'inspection_mode' | 'inspection_domains' | 'inspection_urls' | 'bypass_domains' | 'bypass_urls'>>) => void }) {
  const rules = (value: string) => value.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean)
  return <Panel title="Managed applications" detail="GenAI application connection profiles with provider-specific HTTPS inspection scope and signed fleet rollout"><div className="grid gap-4 p-5 xl:grid-cols-2">{profiles.map((profile) => <div key={`${profile.id}-${profile.updated_at}`} className="rounded-lg border border-slate-800 bg-[#0d1b25] p-4">
    <div className="flex items-center justify-between gap-4"><div><h3 className="text-sm font-medium text-slate-100">{profile.provider}</h3><p className="mt-1 text-xs text-slate-500">Profile: {profile.id}</p></div><button role="switch" aria-checked={profile.enabled} aria-label={`${profile.provider} connection profile enabled`} onClick={() => onUpdate(profile.id, { enabled: !profile.enabled })} className={`relative h-7 w-12 shrink-0 rounded-full transition ${profile.enabled ? 'bg-teal-300' : 'bg-slate-700'}`}><span className={`absolute top-1 size-5 rounded-full bg-[#071018] transition-transform ${profile.enabled ? 'translate-x-6' : 'translate-x-1'}`}/></button></div>
    <label className="mt-4 block text-xs font-medium text-slate-400">Inspection mode<select aria-label={`${profile.provider} inspection mode`} value={profile.inspection_mode} disabled={!profile.enabled} onChange={(event) => onUpdate(profile.id, { inspection_mode: event.target.value as ConnectionProfile['inspection_mode'] })} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 disabled:opacity-40"><option value="discovery">Discovery — connection metadata only</option><option value="conversation">Conversation — TLS content inspection</option></select></label>
    <label className="mt-3 block text-xs font-medium text-slate-400">Provider domains<span className="mt-1 block text-[11px] font-normal text-slate-500">Conversation mode TLS allowlist; discovery mode attribution only</span><textarea aria-label={`${profile.provider} provider domains`} disabled={!profile.enabled} defaultValue={profile.inspection_domains.join('\n')} onBlur={(event) => { const value = rules(event.target.value); if (value.join('\n') !== profile.inspection_domains.join('\n')) onUpdate(profile.id, { inspection_domains: value }) }} className="mt-2 min-h-24 w-full rounded-lg border border-slate-700 bg-[#0b1721] p-3 font-mono text-xs text-slate-200 disabled:opacity-40"/></label>
    <label className="mt-3 block text-xs font-medium text-slate-400">Conversation URLs<span className="mt-1 block text-[11px] font-normal text-slate-500">Used by conversation decoders; TLS scope is host-level</span><textarea aria-label={`${profile.provider} conversation URLs`} disabled={!profile.enabled || profile.inspection_mode !== 'conversation'} defaultValue={profile.inspection_urls.join('\n')} onBlur={(event) => { const value = rules(event.target.value); if (value.join('\n') !== profile.inspection_urls.join('\n')) onUpdate(profile.id, { inspection_urls: value }) }} className="mt-2 min-h-20 w-full rounded-lg border border-slate-700 bg-[#0b1721] p-3 font-mono text-xs text-slate-200 disabled:opacity-40"/></label>
    <p className="mt-3 text-xs leading-5 text-slate-500">Only conversation hosts are TLS-intercepted. Other providers and general web traffic remain metadata-only discovery, reducing CPU, queue growth, and unrelated scan warnings.</p>
    <label className="mt-4 block text-xs font-medium text-slate-400">Domain bypass<span className="mt-1 block text-[11px] font-normal text-slate-500">One host pattern per line, for example *.cloudflare.com</span><textarea aria-label={`${profile.provider} domain bypass`} disabled={!profile.enabled} defaultValue={profile.bypass_domains.join('\n')} onBlur={(event) => { const value = rules(event.target.value); if (value.join('\n') !== profile.bypass_domains.join('\n')) onUpdate(profile.id, { bypass_domains: value }) }} className="mt-2 min-h-20 w-full rounded-lg border border-slate-700 bg-[#0b1721] p-3 font-mono text-xs text-slate-200 disabled:opacity-40"/></label>
    <label className="mt-3 block text-xs font-medium text-slate-400">HTTPS URL bypass<textarea aria-label={`${profile.provider} HTTPS URL bypass`} disabled={!profile.enabled} defaultValue={profile.bypass_urls.join('\n')} onBlur={(event) => { const value = rules(event.target.value); if (value.join('\n') !== profile.bypass_urls.join('\n')) onUpdate(profile.id, { bypass_urls: value }) }} className="mt-2 min-h-20 w-full rounded-lg border border-slate-700 bg-[#0b1721] p-3 font-mono text-xs text-slate-200 disabled:opacity-40"/></label>
    <p className="mt-3 text-xs leading-5 text-amber-200/80">HTTPS bypass applies at CONNECT to the entire matching hostname. Cloudflare challenge hosts, Microsoft authentication hosts, *.msauth.net, *.msftauth.net, and browser.events.data.microsoft.com are mandatory gateway passthrough entries and cannot be TLS-intercepted, even if this profile is disabled.</p>
  </div>)}</div></Panel>
}

export function ShadowAI({ records, query }: { records: ShadowAIRecord[]; query: string }) {
  const visible = records.filter((record) => matches(record, query))
  return <Panel title="Shadow AI inventory" detail="Unapproved provider and MCP service evidence from the last 30 days"><div className="overflow-x-auto"><table className="w-full min-w-[1150px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500"><th className="px-5 py-3 font-medium">Provider / service</th><th className="px-3 py-3 font-medium">Identity evidence</th><th className="px-3 py-3 font-medium">Endpoint</th><th className="px-3 py-3 font-medium">User</th><th className="px-3 py-3 font-medium">Transport</th><th className="px-3 py-3 font-medium">Sessions</th><th className="px-3 py-3 font-medium">Events</th><th className="px-3 py-3 font-medium">Confidence</th><th className="px-5 py-3 text-right font-medium">Last seen</th></tr></thead><tbody>{visible.map((record) => <tr key={record.id} className="border-t border-slate-800/70"><td className="px-5 py-4"><div className="font-medium text-slate-200">{record.provider}</div><div className="mt-1 text-xs text-slate-500">{record.service_name}</div><span className={`mt-2 inline-block rounded px-2 py-0.5 text-[10px] uppercase ${record.identification === 'verified' ? 'bg-teal-300/10 text-teal-300' : 'bg-amber-300/10 text-amber-300'}`}>{record.identification === 'verified' ? 'Verified identity' : record.identification === 'mcp_detected' ? 'MCP detected' : 'Provider identified'}</span></td><td className="max-w-[220px] px-3 py-4 text-xs leading-5 text-slate-400">{record.evidence.join(' · ')}<div className="mt-1 text-slate-500">{record.channels.join(' · ')}</div></td><td className="px-3 py-4 text-slate-400">{record.endpoint_id}</td><td className="px-3 py-4 text-slate-400">{record.endpoint_user}</td><td className="px-3 py-4 uppercase text-slate-400">{record.transports.join(' · ')}</td><td className="px-3 py-4 text-slate-300">{record.sessions}</td><td className="px-3 py-4 text-slate-300">{record.events}</td><td className="px-3 py-4 text-slate-300">{Math.round(record.confidence * 100)}%</td><td className="px-5 py-4 text-right text-slate-400"><Time value={record.last_seen}/></td></tr>)}</tbody></table></div>{!visible.length && <Empty>No unapproved AI providers or MCP services match this view.</Empty>}</Panel>
}
