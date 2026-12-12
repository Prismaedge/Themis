import { useEffect, useMemo, useState } from 'react'
import { ArrowLeft, ArrowRight, Download, MessageSquareText, ShieldAlert } from 'lucide-react'
import { api } from './api'
import type { AttachmentEvidence, Session, SessionReference } from './types'
import { Empty, Panel, Time, VerdictBadge } from './components/UI'
import { browserEvidencePresentation, presentSessionFindings, type SessionFinding } from './findingPresentation'

const matches = (value: unknown, query: string) => !query || JSON.stringify(value).toLowerCase().includes(query.toLowerCase())
const duration = (seconds: number) => seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`

export function Sessions({ sessions, query, request }: { sessions: Session[]; query: string; request?: { reference: SessionReference; nonce: number } }) {
  const [provider, setProvider] = useState('all')
  const [selected, setSelected] = useState<Session | undefined>(() => request ? sessions.find((session) => session.id === request.reference.id && session.endpoint_id === request.reference.endpoint_id) : undefined)
  const [page, setPage] = useState(0)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState('')
  const providers = useMemo(() => [...new Set(sessions.map((session) => session.provider))].sort(), [sessions])
  const filtered = sessions.filter((session) => (provider === 'all' || session.provider === provider) && matches(session, query))
  const pages = Math.max(1, Math.ceil(filtered.length / 25))
  const visible = filtered.slice(page * 25, page * 25 + 25)
  useEffect(() => {
    if (!selected || selected.messages) return
    let active = true
    const load = async () => {
      setDetailLoading(true); setDetailError('')
      try { if (active) setSelected(await api.sessionDetail(selected.id, selected.endpoint_id)) }
      catch (cause) { if (active) setDetailError(cause instanceof Error ? cause.message : 'Unable to load redacted session evidence') }
      finally { if (active) setDetailLoading(false) }
    }
    void load()
    return () => { active = false }
  }, [selected])
  const exportSession = () => {
    if (!selected) return
    const url = URL.createObjectURL(new Blob([JSON.stringify(selected, null, 2)], { type: 'application/json' }))
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = `themis-session-${selected.id.replaceAll(/[^a-zA-Z0-9_.-]/g, '_')}.json`; anchor.click(); URL.revokeObjectURL(url)
  }
  if (selected) return <div className="space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-3"><button onClick={() => setSelected(undefined)} className="flex min-h-11 items-center gap-2 rounded-lg border border-slate-700 px-4 text-sm text-slate-300 hover:border-teal-300/50"><ArrowLeft size={16}/>All sessions</button><button onClick={exportSession} disabled={detailLoading || !selected.messages} className="flex min-h-11 items-center gap-2 rounded-lg border border-slate-700 px-4 text-sm text-slate-300 hover:border-teal-300/50 disabled:cursor-not-allowed disabled:opacity-40"><Download size={16}/>Export redacted session</button></div>
    <Panel title={`${selected.provider} · ${selected.endpoint_id}`} detail={`${selected.id} · User: ${selected.endpoint_user}`} action={<span className={`rounded-full px-3 py-1 text-xs ${selected.status === 'active' ? 'bg-teal-300/10 text-teal-300' : 'bg-slate-700 text-slate-400'}`}>{selected.status}</span>}>
      <div className="grid grid-cols-2 gap-4 border-b border-slate-800 p-5 md:grid-cols-6">{[
        ['Started', <Time value={selected.started_at}/>], ['Duration', duration(selected.duration_seconds)], ['Messages', selected.message_count],
        ['Transport', selected.transports.join(' · ').toUpperCase()], ['Confidence', `${Math.round(selected.confidence * 100)}%`], ['Findings', selected.finding_count],
      ].map(([label, value]) => <div key={String(label)}><div className="text-[11px] uppercase tracking-wider text-slate-500">{label}</div><div className="mt-2 text-sm text-slate-200">{value}</div></div>)}</div>
      {selected.behavior && <div className="border-b border-slate-800 p-5">
        <h3 className="text-sm font-medium text-slate-200">Behavior evidence</h3>
        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <div><div className="text-[11px] uppercase tracking-wider text-slate-500">Purpose</div><p className="mt-2 text-sm text-slate-200">{selected.behavior.intent.label}</p><p className="mt-1 text-xs capitalize text-slate-500">{selected.behavior.intent.origin}{selected.behavior.intent.origin === 'inferred' ? ` · ${Math.round(selected.behavior.intent.confidence * 100)}% confidence` : ''}</p></div>
          <div><div className="text-[11px] uppercase tracking-wider text-slate-500">Observed sources</div><p className="mt-2 text-sm leading-6 text-slate-300">{selected.behavior.sources.join(' · ')}</p></div>
          <div><div className="text-[11px] uppercase tracking-wider text-slate-500">Observed destinations</div><p className="mt-2 text-sm leading-6 text-slate-300">{selected.behavior.destinations.join(' · ')}</p></div>
        </div>
        <div className="mt-4 flex flex-wrap gap-2">{selected.behavior.classifications.map((classification) => <span key={classification.id} className="rounded-full border border-slate-700 px-3 py-1 text-xs text-slate-300">{classification.label} · {classification.event_count} message{classification.event_count === 1 ? '' : 's'}{classification.detectors.length ? ` · ${classification.detectors.join(', ')}` : ''}</span>)}</div>
        <p className="mt-4 text-xs leading-5 text-slate-500">Evidence contains redacted content and observed messages only. Policy versions: {selected.behavior.policy_versions.length ? selected.behavior.policy_versions.join(' · ') : 'not supplied by the gateway'}.</p>
      </div>}
      {selected.browser_observations && selected.browser_observations.length > 0 && <details className="border-b border-slate-800 p-5">
        <summary className="cursor-pointer text-sm font-medium text-slate-300">Browser sensor · {selected.browser_observations.length} observation{selected.browser_observations.length === 1 ? '' : 's'}</summary>
        <div className="mt-3 space-y-2">{selected.browser_observations.map((observation) => {
          const presentation = browserEvidencePresentation(observation)
          return <div key={observation.attempt_id} className="rounded-lg border border-slate-700 bg-[#0e1d28] p-3">
            <div className="text-xs text-slate-300">{presentation.title}</div>
            <p className="mt-1 text-xs leading-5 text-slate-400">{presentation.explanation}</p>
            <p className="mt-2 text-xs text-slate-500">{observation.artifact_kind === 'attachment' ? 'File' : 'Prompt'} · {observation.coverage.replaceAll('_', ' ')} · {observation.reason_code}</p>
          </div>
        })}</div>
      </details>}
      {selected.findings.length > 0 && <SessionFindings findings={selected.findings}/>}
      {selected.analysis_warnings && selected.analysis_warnings.length > 0 && <details className="border-b border-slate-800 p-5"><summary className="cursor-pointer text-sm font-medium text-slate-300">Integration health · {selected.analysis_warnings.length} analyzer warning{selected.analysis_warnings.length === 1 ? '' : 's'}</summary><div className="mt-3 space-y-2">{selected.analysis_warnings.map((warning) => <div key={warning.id} className="rounded-lg border border-slate-700 bg-[#0e1d28] p-3"><span className="text-xs text-slate-300">{warning.kind} · {warning.source}</span><p className="mt-1 text-xs text-slate-400">{warning.description}</p></div>)}</div><p className="mt-3 text-xs text-slate-500">These are analyzer availability events, not PII findings.</p></details>}
      <div className="space-y-4 p-5">
        {detailLoading && <div role="status" className="py-8 text-center text-sm text-slate-400">Loading redacted session evidence…</div>}
        {detailError && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-4 text-sm text-red-200"><p>{detailError}</p><button onClick={() => setSelected({ ...selected })} className="mt-3 min-h-10 rounded border border-red-300/30 px-3">Retry session evidence</button></div>}
        {!detailLoading && !detailError && selected.messages?.map((message) => <div key={message.id} className={`max-w-4xl rounded-xl border p-4 ${message.direction === 'outbound' ? 'ml-auto border-teal-300/20 bg-teal-300/[0.04]' : 'border-slate-700 bg-[#0d1b25]'}`}><div className="mb-3 flex items-center justify-between gap-3"><span className="text-xs uppercase tracking-wider text-slate-400">{message.direction === 'outbound' ? 'User' : selected.provider} · <Time value={message.occurred_at}/></span><VerdictBadge verdict={message.verdict}/></div><p className="whitespace-pre-wrap break-words text-sm leading-6 text-slate-300">{message.content}</p></div>)}
      </div>
      <div className="border-t border-slate-800 px-5 py-4 text-xs leading-5 text-slate-500">Attribution: {selected.evidence.join(' · ')}. Only decoded, redacted messages are shown; connection telemetry is excluded.</div>
    </Panel>
  </div>
  return <Panel title="Sessions" detail="Provider-attributed AI conversations with request/response timelines" action={<select aria-label="Filter sessions by provider" value={provider} onChange={(event) => { setProvider(event.target.value); setPage(0) }} className="min-h-10 rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200"><option value="all">All providers</option>{providers.map((name) => <option key={name}>{name}</option>)}</select>}>
    {visible.length ? <div className="overflow-x-auto"><table className="w-full min-w-[1150px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500"><th className="px-5 py-3 font-medium">Session</th><th className="px-3 py-3 font-medium">Endpoint</th><th className="px-3 py-3 font-medium">User</th><th className="px-3 py-3 font-medium">Started</th><th className="px-3 py-3 font-medium">Duration</th><th className="px-3 py-3 font-medium">Messages</th><th className="px-3 py-3 font-medium">Findings</th><th className="px-3 py-3 font-medium">Status</th><th className="px-5 py-3"/></tr></thead><tbody>{visible.map((session) => <tr key={`${session.endpoint_id}:${session.id}`} onClick={() => setSelected(session)} className="cursor-pointer border-t border-slate-800/70 hover:bg-slate-800/35"><td className="px-5 py-4"><div className="flex items-center gap-2 font-medium text-slate-200"><MessageSquareText size={16} className="text-teal-300"/>{session.provider}</div><div className="mt-1 max-w-[240px] truncate font-mono text-xs text-slate-500" title={session.id}>{session.id}</div></td><td className="px-3 py-4 text-slate-400">{session.endpoint_id}</td><td className="px-3 py-4 text-slate-400">{session.endpoint_user}</td><td className="px-3 py-4 text-slate-400"><Time value={session.started_at}/></td><td className="px-3 py-4 text-slate-400">{duration(session.duration_seconds)}</td><td className="px-3 py-4 text-slate-300">{session.message_count}</td><td className={`px-3 py-4 ${session.finding_count ? 'text-amber-300' : 'text-slate-400'}`}>{session.finding_count}</td><td className="px-3 py-4"><span className={`rounded-full px-2 py-1 text-xs ${session.status === 'active' ? 'bg-teal-300/10 text-teal-300' : 'bg-slate-800 text-slate-400'}`}>{session.status}</span></td><td className="px-5 py-4 text-right text-teal-300"><ArrowRight className="ml-auto" size={16}/></td></tr>)}</tbody></table></div> : <Empty>No redacted AI sessions match this view. Gemini or Copilot must complete a decoded conversation through the central gateway.</Empty>}
    <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-500"><span>{filtered.length} sessions · 25 per page</span><div className="flex gap-2"><button disabled={page === 0} onClick={() => setPage(page - 1)} className="min-h-9 rounded border border-slate-700 px-3 disabled:opacity-40">Previous</button><span className="py-2">{page + 1} / {pages}</span><button disabled={page >= pages - 1} onClick={() => setPage(page + 1)} className="min-h-9 rounded border border-slate-700 px-3 disabled:opacity-40">Next</button></div></div>
  </Panel>
}

function SessionFindings({ findings }: { findings: SessionFinding[] }) {
  const presentation = presentSessionFindings(findings)
  return <div className="border-b border-slate-800 p-5">
    <h3 className="flex items-center gap-2 text-sm font-medium text-amber-200"><ShieldAlert size={16}/>Related findings</h3>
    {presentation.grouped && <p className="mt-2 text-xs leading-5 text-slate-500">One primary incident describes the attachment movement. Additional rule matches are supporting detections from the same upload, not separate incidents.</p>}
    <div className="mt-3 space-y-2">{presentation.primary.map((finding) => <FindingCard key={finding.id} finding={finding} role={presentation.grouped ? 'primary' : 'standard'}/>)}</div>
    {presentation.supporting.length > 0 && <details className="mt-4 rounded-lg border border-slate-700 bg-slate-800/20">
      <summary className="cursor-pointer p-3 text-sm font-medium text-slate-300">Supporting evidence · {presentation.supporting.length} detection{presentation.supporting.length === 1 ? '' : 's'}</summary>
      <div className="border-t border-slate-700 p-3">
        <p className="mb-3 text-xs leading-5 text-slate-500">These rule matches add detector context to the primary attachment finding. They do not create additional uploads or incidents.</p>
        <div className="space-y-2">{presentation.supporting.map(({ finding, reason }) => <FindingCard key={finding.id} finding={finding} role="supporting" reason={reason}/>)}</div>
      </div>
    </details>}
  </div>
}

function FindingCard({ finding, role, reason = '' }: { finding: SessionFinding; role: 'primary' | 'supporting' | 'standard'; reason?: string }) {
  return <div className={`rounded-lg border p-3 ${role === 'supporting' ? 'border-slate-700 bg-[#0e1d28]' : 'border-amber-300/20 bg-amber-300/[0.04]'}`}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className={`text-xs ${role === 'supporting' ? 'text-slate-300' : 'text-amber-200'}`}>{finding.kind} · {finding.source} · {finding.severity}</span>
      {role === 'primary' && <span className="rounded-full bg-amber-300/10 px-2 py-1 text-[11px] font-medium text-amber-200">Primary finding</span>}
      {role === 'supporting' && <span className="rounded-full bg-slate-700 px-2 py-1 text-[11px] font-medium text-slate-300">Supporting detection</span>}
    </div>
    <div className="mt-2 font-mono text-xs text-slate-300">Rule: {finding.rule_id || finding.kind}</div>
    <p className="mt-1 text-xs text-slate-400">{finding.description}</p>
    {role === 'primary' && <p className="mt-2 text-xs leading-5 text-slate-400"><span className="font-medium text-slate-300">Why primary:</span> Complete attachment inspection identified restricted bulk data and its external AI movement. This is the incident to triage.</p>}
    {reason && <p className="mt-2 text-xs leading-5 text-slate-400"><span className="font-medium text-slate-300">Why it appears:</span> {reason}</p>}
    {finding.attachment && <AttachmentDetails evidence={finding.attachment}/>}
    {(finding.confidence !== undefined || finding.attack_mappings?.length) && <p className="mt-2 text-xs text-slate-500">{finding.confidence !== undefined && <>Confidence: {Math.round(finding.confidence * 100)}%</>}{finding.confidence !== undefined && finding.attack_mappings?.length ? ' · ' : ''}{finding.attack_mappings?.length ? `MITRE ATT&CK: ${finding.attack_mappings.map((mapping) => mapping.technique_id).join(', ')}` : ''}</p>}
  </div>
}

function AttachmentDetails({ evidence }: { evidence: AttachmentEvidence }) {
  const categories = [...new Set((evidence.sensitive_columns || []).flatMap((column) => column.categories || []))].sort()
  return <div className="mt-2 rounded border border-slate-700/60 p-2 text-xs leading-5 text-slate-400" aria-label="Attachment inspection evidence">
    <div className="font-medium text-slate-300">Attachment: {evidence.format.toUpperCase()} · {evidence.size_bytes.toLocaleString()} bytes{evidence.rows !== undefined ? ` · ${evidence.rows.toLocaleString()} rows` : ''}</div>
    <div className="mt-1">Coverage: {evidence.complete ? 'full inspection' : evidence.coverage.replaceAll('_', ' ')}{evidence.restricted ? ' · Restricted bulk data' : ''} · SHA-256 {evidence.sha256.slice(0, 16)}…</div>
    {evidence.reason && <div className="mt-1">{evidence.reason}</div>}
    {categories.length > 0 && <div className="mt-1">Sensitive categories: {categories.join(' · ')}</div>}
  </div>
}
