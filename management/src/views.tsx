import { useState } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ArrowRight, CheckCircle2, Download, Eye, FileKey2, Filter, LockKeyhole, Network, ShieldAlert, ShieldCheck, Siren, Sparkles } from 'lucide-react'
import type { AtlasEvent, BehaviorRisk, Bootstrap, Conversation, Endpoint, Incident, Policy, View } from './types'
import { Empty, Panel, StatusDot, Time, VerdictBadge } from './components/UI'

const matches = (value: unknown, query: string) => !query || JSON.stringify(value).toLowerCase().includes(query.toLowerCase())

export function Overview({ data, query, onNavigate, onEvent }: { data: Bootstrap; query: string; onNavigate: (view: View) => void; onEvent: (event: AtlasEvent) => void }) {
  const cards = [
    { label: 'Mediated flows', value: data.metrics.mediated_flows, note: 'Last 24 hours', icon: Network },
    { label: 'Throughput', value: data.metrics.throughput_per_hour, note: 'Flows / hour average', icon: Sparkles },
    { label: 'Open incidents', value: data.metrics.open_incidents, note: `${data.metrics.redactions} redactions applied`, icon: Siren, alert: true },
    { label: 'Shadow AI', value: data.metrics.shadow_ai, note: 'Provider / endpoint pairs', icon: Eye, alert: true },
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
          {[['Endpoints online', `${data.metrics.protected_endpoints} / ${data.endpoints.length}`], ['Core enforcement', 'Active'], ['Signed rules', 'Verified'], ['Content privacy', 'Local first']].map(([label, value]) => <div key={label} className="flex items-center justify-between border-b border-slate-800 pb-3 last:border-0 last:pb-0"><span className="text-sm text-slate-400">{label}</span><span className="text-sm font-medium text-slate-200">{value}</span></div>)}
          <button onClick={() => onNavigate('policies')} className="flex min-h-11 w-full items-center justify-center gap-2 rounded-lg bg-teal-300 px-4 py-2 text-sm font-semibold text-[#082023] transition hover:bg-teal-200">Manage firewall policy<ArrowRight size={16} /></button>
        </div>
      </Panel>
    </div>
    <Panel title="Latest endpoint events" detail="Select an event to inspect its evidence and attribution" action={<button className="min-h-11 text-sm font-medium text-teal-300 hover:text-teal-200" onClick={() => onNavigate('incidents')}>Review incidents</button>}>
      {events.length ? <div className="overflow-x-auto"><table className="w-full min-w-[700px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500"><th className="px-5 py-3 font-medium">Time</th><th className="px-3 py-3 font-medium">AI provider</th><th className="px-3 py-3 font-medium">Endpoint</th><th className="px-3 py-3 font-medium">Transport</th><th className="px-3 py-3 font-medium">Verdict</th><th className="px-5 py-3 text-right font-medium">Evidence</th></tr></thead><tbody>{events.map((event) => <tr key={event.event_id} onClick={() => onEvent(event)} className="cursor-pointer border-t border-slate-800/70 transition hover:bg-slate-800/35"><td className="px-5 py-3 text-slate-400"><Time value={event.occurred_at}/></td><td className="px-3 py-3 font-medium text-slate-200">{event.decision.attribution.provider}{event.decision.attribution.shadow_ai && <span className="ml-2 text-[10px] uppercase text-amber-300">Shadow</span>}</td><td className="px-3 py-3 text-slate-400">{event.endpoint_id}</td><td className="px-3 py-3 uppercase text-slate-400">{event.decision.transport}</td><td className="px-3 py-3"><VerdictBadge verdict={event.decision.verdict}/></td><td className="px-5 py-3 text-right text-teal-300"><ArrowRight className="ml-auto" size={16}/></td></tr>)}</tbody></table></div> : <Empty>No events match the current search.</Empty>}
    </Panel>
  </div>
}

export function Incidents({ incidents, query, onResolve, onSelect }: { incidents: Incident[]; query: string; onResolve: (id: string) => void; onSelect: (incident: Incident) => void }) {
  const [filter, setFilter] = useState('open')
  const visible = incidents.filter((i) => (filter === 'all' || i.status === filter) && matches(i, query))
  return <Panel title="Incident queue" detail="Blocks and redactions from mediated endpoint traffic" action={<div className="flex rounded-lg border border-slate-700 p-1">{['open', 'resolved', 'all'].map((item) => <button key={item} onClick={() => setFilter(item)} className={`min-h-9 rounded-md px-3 text-xs capitalize ${filter === item ? 'bg-slate-700 text-slate-100' : 'text-slate-400 hover:text-slate-200'}`}>{item}</button>)}</div>}>
    {visible.length ? <div className="divide-y divide-slate-800">{visible.map((incident) => <div key={incident.id} className="flex flex-col gap-4 p-5 md:flex-row md:items-center">
      <button onClick={() => onSelect(incident)} className="flex min-h-11 flex-1 items-center gap-4 text-left"><span className={`grid size-10 shrink-0 place-items-center rounded-lg ${incident.status === 'resolved' ? 'bg-teal-300/10 text-teal-300' : 'bg-red-400/10 text-red-300'}`}>{incident.status === 'resolved' ? <CheckCircle2 size={19}/> : <ShieldAlert size={19}/>}</span><span><span className="block text-sm font-medium text-slate-100">{incident.title}</span><span className="mt-1 block text-xs text-slate-500">{incident.id} · {incident.provider} · {incident.endpoint_id}</span></span></button>
      <div className="flex items-center gap-3 pl-14 md:pl-0"><span className="text-xs text-slate-400"><Time value={incident.occurred_at}/></span>{incident.status === 'open' ? <button onClick={() => onResolve(incident.id)} className="min-h-11 rounded-lg border border-slate-600 px-4 text-xs font-medium text-slate-200 hover:border-teal-300/60 hover:text-teal-200">Resolve</button> : <span className="text-xs text-teal-300">Resolved</span>}</div>
    </div>)}</div> : <Empty>No {filter} incidents match this view.</Empty>}
  </Panel>
}

export function Policies({ policies, onUpdate }: { policies: Policy[]; onUpdate: (id: string, patch: Partial<Pick<Policy, 'enabled' | 'action'>>) => void }) {
  return <div className="space-y-5"><div className="rounded-xl border border-teal-300/20 bg-teal-300/[0.04] p-5"><div className="flex items-start gap-3"><FileKey2 className="mt-1 text-teal-300" size={20}/><div><h2 className="text-sm font-semibold text-slate-100">Signed policy lifecycle</h2><p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">Policy changes persist in Atlas Management. Endpoint enforcement uses signed Pipelock bundles with freshness, signer pinning, and rollback protection.</p></div></div></div>
    <Panel title="Firewall and DLP policies" detail="Changes are saved immediately to the management store"><div className="divide-y divide-slate-800">{policies.map((policy) => <div key={policy.id} className="grid gap-4 p-5 lg:grid-cols-[minmax(0,1fr)_170px_150px] lg:items-center">
      <div><div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-medium text-slate-100">{policy.name}</h3><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-400">{policy.category}</span></div><p className="mt-2 text-sm leading-6 text-slate-400">{policy.description}</p><p className="mt-1 text-xs text-slate-500">Scope: {policy.scope}</p></div>
      <label className="flex min-h-11 items-center justify-between gap-3 text-sm text-slate-300 lg:justify-center"><span>Enforcement</span><button role="switch" aria-checked={policy.enabled} aria-label={`${policy.name} enabled`} onClick={() => onUpdate(policy.id, { enabled: !policy.enabled })} className={`relative h-7 w-12 rounded-full transition ${policy.enabled ? 'bg-teal-300' : 'bg-slate-700'}`}><span className={`absolute top-1 size-5 rounded-full bg-[#071018] transition-transform ${policy.enabled ? 'translate-x-6' : 'translate-x-1'}`}/></button></label>
      <select aria-label={`${policy.name} action`} disabled={!policy.enabled} value={policy.action} onChange={(e) => onUpdate(policy.id, { action: e.target.value })} className="min-h-11 rounded-lg border border-slate-600 bg-[#0e1d28] px-3 text-sm capitalize text-slate-200 disabled:cursor-not-allowed disabled:opacity-40"><option value="block">Block</option><option value="redact">Redact</option><option value="observe">Observe</option></select>
    </div>)}</div></Panel></div>
}

export function Endpoints({ endpoints, query }: { endpoints: Endpoint[]; query: string }) {
  const visible = endpoints.filter((e) => matches(e, query))
  return <Panel title="Windows endpoint fleet" detail="Coverage is based on mediated evidence, not application installation"><div className="overflow-x-auto"><table className="w-full min-w-[850px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500"><th className="px-5 py-3 font-medium">Endpoint</th><th className="px-3 py-3 font-medium">User</th><th className="px-3 py-3 font-medium">Platform</th><th className="px-3 py-3 font-medium">Policy</th><th className="px-3 py-3 font-medium">Coverage</th><th className="px-3 py-3 font-medium">Status</th><th className="px-5 py-3 text-right font-medium">Last seen</th></tr></thead><tbody>{visible.map((endpoint) => <tr key={endpoint.id} className="border-t border-slate-800/70"><td className="px-5 py-4"><div className="font-medium text-slate-200">{endpoint.hostname}</div><div className="mt-1 text-xs text-slate-500">{endpoint.id} · v{endpoint.version}</div></td><td className="px-3 py-4 text-slate-400">{endpoint.user}</td><td className="px-3 py-4 text-slate-400">{endpoint.os}</td><td className="px-3 py-4 text-slate-300">{endpoint.policy}</td><td className="px-3 py-4 text-slate-400">{endpoint.coverage}</td><td className="px-3 py-4 text-slate-300"><StatusDot status={endpoint.status}/></td><td className="px-5 py-4 text-right text-slate-400"><Time value={endpoint.last_seen}/></td></tr>)}</tbody></table></div>{!visible.length && <Empty>No endpoints match the current search.</Empty>}</Panel>
}

export function Conversations({ conversations, query }: { conversations: Conversation[]; query: string }) {
  const [provider, setProvider] = useState('all')
  const [selectedID, setSelectedID] = useState<string>()
  const visible = conversations.filter((c) => (provider === 'all' || c.provider === provider) && matches(c, query))
  const selected = visible.find((c) => c.id === selectedID) || visible[0]
  const exportConversation = () => {
    if (!selected) return
    const url = URL.createObjectURL(new Blob([JSON.stringify(selected, null, 2)], { type: 'application/json' }))
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = `${selected.id}.json`; anchor.click(); URL.revokeObjectURL(url)
  }
  return <div className="grid gap-5 lg:grid-cols-[320px_minmax(0,1fr)]">
    <Panel title="Conversation history" detail="Redacted content only when explicitly exported"><div className="border-b border-slate-800 p-3"><div className="flex items-center gap-2"><Filter size={15} className="text-slate-500"/><select aria-label="Filter conversations by provider" value={provider} onChange={(e) => setProvider(e.target.value)} className="min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200"><option value="all">All providers</option>{['Gemini', 'Microsoft Copilot', 'DeepSeek', 'Kimi'].map((name) => <option key={name}>{name}</option>)}</select></div></div><div className="max-h-[560px] overflow-y-auto">{visible.map((conversation) => <button key={conversation.id} onClick={() => setSelectedID(conversation.id)} className={`min-h-16 w-full border-b border-slate-800 px-4 py-3 text-left transition ${selected?.id === conversation.id ? 'bg-teal-300/[0.07]' : 'hover:bg-slate-800/40'}`}><div className="flex items-center justify-between"><span className="text-sm font-medium text-slate-200">{conversation.provider}</span><span className="text-[11px] text-slate-500"><Time value={conversation.last_seen}/></span></div><div className="mt-1 truncate text-xs text-slate-500">{conversation.id}</div></button>)}{!visible.length && <Empty>No conversations match.</Empty>}</div></Panel>
    <Panel title={selected ? `${selected.provider} · ${selected.endpoint_id}` : 'Conversation detail'} detail={selected?.id} action={selected && <button onClick={exportConversation} className="flex min-h-11 items-center gap-2 rounded-lg border border-slate-600 px-3 text-xs text-slate-300 hover:border-teal-300/50 hover:text-teal-200"><Download size={15}/>Export</button>}>
      {selected ? <div className="space-y-4 p-5">{selected.messages.map((message) => <div key={message.id} className="rounded-lg border border-slate-800 bg-[#0d1b25] p-4"><div className="mb-3 flex items-center justify-between"><span className="text-xs uppercase tracking-wider text-slate-500">{message.direction} · <Time value={message.occurred_at}/></span><VerdictBadge verdict={message.verdict}/></div><p className="text-sm leading-6 text-slate-300">{message.content}</p></div>)}</div> : <Empty>Select a conversation to inspect retained evidence.</Empty>}
    </Panel>
  </div>
}

export function Behavior({ risks, query }: { risks: BehaviorRisk[]; query: string }) {
  const visible = risks.filter((risk) => matches(risk, query))
  return <Panel title="User and endpoint behavior" detail="Explainable 24-hour risk signals from event metadata; no prompt content is scored"><div className="divide-y divide-slate-800">{visible.map((risk) => <div key={`${risk.endpoint_id}-${risk.provider}`} className="grid gap-4 p-5 lg:grid-cols-[minmax(0,1fr)_120px_180px] lg:items-center">
    <div><div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-medium text-slate-100">{risk.endpoint_id} · {risk.provider}</h3><span className={`rounded px-2 py-1 text-[10px] uppercase ${risk.risk === 'high' ? 'bg-red-400/15 text-red-300' : risk.risk === 'medium' ? 'bg-amber-400/15 text-amber-300' : 'bg-teal-300/10 text-teal-300'}`}>{risk.risk} risk</span></div><p className="mt-2 text-sm leading-6 text-slate-400">{risk.reasons.length ? risk.reasons.join(' · ') : 'No elevated behavior signals'}</p><p className="mt-1 text-xs text-slate-500">Last activity: <Time value={risk.last_seen}/></p></div>
    <div><div className="text-2xl font-semibold text-slate-100">{risk.score}</div><div className="text-xs text-slate-500">Risk score / 100</div></div>
    <div className="text-sm leading-6 text-slate-400">{risk.events} events<br/>{risk.blocked} blocked · {risk.redactions} redacted<br/>{risk.sessions} sessions</div>
  </div>)}{!visible.length && <Empty>No behavior signals match this view.</Empty>}</div></Panel>
}

export function Integrations({ integrations }: { integrations: Bootstrap['integrations'] }) {
  const icons = [ShieldCheck, Siren, LockKeyhole, FileKey2]
  return <div className="space-y-5"><div className="grid gap-4 md:grid-cols-2">{integrations.map((integration, index) => { const Icon = icons[index] || ShieldCheck; return <div key={integration.name} className="rounded-xl border border-slate-700/50 bg-[#0b1721] p-5"><div className="flex items-start justify-between"><span className="grid size-11 place-items-center rounded-lg bg-teal-300/10 text-teal-300"><Icon size={21}/></span><StatusDot status={integration.status}/></div><h2 className="mt-4 text-base font-semibold text-slate-100">{integration.name}</h2><p className="mt-2 text-sm leading-6 text-slate-400">{integration.detail}</p></div>})}</div>
    <Panel title="Decision composition" detail="The endpoint boundary owns the final verdict"><div className="grid gap-4 p-5 md:grid-cols-4">{['Mediate traffic', 'Attribute provider', 'Apply rules + AI', 'Export safe evidence'].map((step, index) => <div key={step} className="relative rounded-lg border border-slate-800 bg-[#0d1b25] p-4"><span className="text-xs text-teal-300">0{index + 1}</span><p className="mt-2 text-sm font-medium text-slate-200">{step}</p></div>)}</div><div className="border-t border-slate-800 p-5 text-sm leading-6 text-slate-400">Presidio supplies PII findings and redaction offsets. AI Guardrail returns enforcement findings. AI Firewall receives metadata-only events by default; raw conversation content is never included in evidence.</div></Panel>
  </div>
}
