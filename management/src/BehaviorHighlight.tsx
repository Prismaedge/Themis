import { ArrowRight, ShieldAlert, X } from 'lucide-react'
import type { BehaviorFlow, SessionReference } from './types'
import { formatKeyTakeaway, severityColors } from './behaviorTakeaway'
import { Time } from './components/UI'

export function KeyTakeaway({ flow, severity, onSeverity }: {
  flow: BehaviorFlow | undefined
  severity: string
  onSeverity: (severity: string) => void
}) {
  const caption = formatKeyTakeaway(flow)
  return <div className="border-b border-red-400/20 bg-red-400/[0.045] px-5 py-4">
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="max-w-3xl">
        <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-red-200"><ShieldAlert size={15} />Key takeaway</div>
        {flow ? <>
          <p className="mt-2 text-base font-medium leading-7 text-red-200">{caption}</p>
          <p className="mt-1 text-xs leading-5 text-red-200">{flow.session_count} distinct sessions · {flow.event_count} observed messages · {flow.severity} severity</p>
        </> : <p className="mt-2 text-sm leading-6 text-red-200">No critical or high-severity sensitive-data paths are present in this scope.</p>}
      </div>
      <div className="flex flex-wrap gap-1 rounded-lg border border-red-400/15 bg-[#0b1721] p-1" role="group" aria-label="Severity focus">
        {(['critical', 'high', 'medium', 'other', 'all'] as const).map((value) => <button
          key={value}
          type="button"
          aria-pressed={severity === value}
          onClick={() => onSeverity(value)}
          className={`min-h-11 rounded-md px-3 text-xs font-medium transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-200 ${severity === value ? 'bg-red-400/15 text-red-200' : 'text-slate-400 hover:bg-red-400/10 hover:text-slate-100'}`}
        >{value === 'all' ? 'Everything' : value[0].toUpperCase() + value.slice(1)}</button>)}
      </div>
    </div>
  </div>
}

export function FlaggedSessionsRail({ flow, onSession, onClose }: {
  flow: BehaviorFlow
  onSession: (reference: SessionReference) => void
  onClose: () => void
}) {
  return <aside className="animate-in fade-in slide-in-from-right-4 border-t border-slate-800 bg-[#09141d] duration-300 motion-reduce:animate-none xl:border-l xl:border-t-0" aria-label="Flagged sessions for selected behavior path">
    <div className="border-b border-slate-800 p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-red-200">Highlighted flow</p>
          <h3 className="mt-2 break-words text-sm font-semibold leading-6 text-slate-100">{flow.intent} → {flow.classification}</h3>
          <p className="mt-1 break-words text-xs leading-5 text-slate-400">Landed in {flow.destination}</p>
        </div>
        <button type="button" onClick={onClose} className="grid size-11 shrink-0 place-items-center rounded-lg border border-slate-700 text-slate-400 transition hover:border-red-300/40 hover:text-red-200 focus-visible:outline-2 focus-visible:outline-red-200" aria-label="Clear selected behavior path"><X size={16} /></button>
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-3 text-xs">
        <span className="font-semibold" style={{ color: severityColors[flow.severity] }}>{flow.session_count} sessions</span>
        <span className="uppercase" style={{ color: severityColors[flow.severity] }}>{flow.severity}</span>
        <span className="text-slate-500">{flow.event_count} messages</span>
      </div>
      <p className="mt-3 text-xs leading-5 text-slate-500">Intent: {flow.intent_origin}{flow.intent_origin === 'inferred' ? ` · ${Math.round(flow.intent_confidence * 100)}% confidence` : ''} · Providers: {flow.providers.join(', ')}</p>
    </div>
    <div className="max-h-[440px] divide-y divide-slate-800 overflow-y-auto">
      {flow.session_refs.map((reference) => <button
        key={`${reference.endpoint_id}:${reference.id}`}
        type="button"
        onClick={() => onSession(reference)}
        className="group w-full px-5 py-4 text-left transition hover:bg-red-400/[0.05] focus-visible:bg-red-400/[0.07] focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-red-200"
      >
        <span className="flex items-start justify-between gap-3">
          <span className="min-w-0">
            <span className="block break-words text-sm font-medium leading-6 text-slate-200">{reference.provider} · {flow.intent}</span>
            <span className="mt-1 block text-xs leading-5 text-slate-500">{reference.endpoint_user} · {reference.endpoint_id} · <Time value={reference.last_seen} /></span>
          </span>
          <span className="shrink-0 text-xs font-medium" style={{ color: severityColors[flow.severity] }}>1 session</span>
        </span>
        <span className="mt-2 flex items-center justify-between gap-3 text-xs text-slate-500">
          <span>{reference.intent_origin === 'inferred' ? `${Math.round(reference.intent_confidence * 100)}% intent confidence` : 'Declared intent'}</span>
          <span className="flex items-center gap-1 font-medium text-red-200">Open session<ArrowRight size={14} className="transition-transform group-hover:translate-x-0.5" /></span>
        </span>
      </button>)}
    </div>
    <p className="border-t border-slate-800 px-5 py-3 text-[11px] leading-5 text-slate-500">
      Flagged activities for this selected path. Values are session counts and metadata, not sensitive content.
      {flow.session_refs_truncated ? ' Only the 100 most recent references are shown.' : ''}
    </p>
  </aside>
}
