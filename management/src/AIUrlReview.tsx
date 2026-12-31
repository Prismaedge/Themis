import { useCallback, useEffect, useState } from 'react'
import type { KeyboardEvent } from 'react'
import { RefreshCw } from 'lucide-react'
import { api } from './api'
import { AIUrlProcessing } from './AIUrlProcessing'
import { ReviewedUrlClassifications } from './ReviewedUrlClassifications'
import { UrlVerdictSettings } from './UrlVerdictSettings'
import { AiTrainingFeedback } from './AiTrainingFeedback'
import type { UrlVerdictSettings as UrlVerdictSettingsDto, UrlClassificationRuntimeStatus } from './types'

const sections = [
  ['processing', 'Processing'],
  ['reviewed', 'Reviewed labels'],
  ['provider', 'Provider & feeds'],
  ['feedback', 'AI feedback'],
] as const

type Section = typeof sections[number][0]

const emptyStatus: UrlClassificationRuntimeStatus = {
  collection: { enabled: false, allowlisted_endpoints: 0 }, worker: { enabled: false },
  evidence: { enabled: false, status: 'disabled' }, model: { configured: false, model_version: '', endpoint_protocol: '' },
  jobs: { pending: 0, fetching: 0, analyzing: 0, suggested: 0, abstained: 0, failed: 0, cancelled: 0, approved: 0, rejected: 0, active: 0, queued: 0, workers: 2, max_pending: 1000, last_error_class: '' },
}

export function AIUrlReview({ urlVerdictSettings, onUpdateUrlVerdict, refreshRevision }: {
  refreshRevision: number
  urlVerdictSettings: UrlVerdictSettingsDto
  onUpdateUrlVerdict: (patch: Partial<Pick<UrlVerdictSettingsDto, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale' | 'evidence_max_html_bytes'>>) => Promise<void>
}) {
  const [active, setActive] = useState<Section>('processing')
  const [runtime, setRuntime] = useState<UrlClassificationRuntimeStatus>(emptyStatus)
  const [statusLoading, setStatusLoading] = useState(false)
  const [statusError, setStatusError] = useState('')
  const [statusRefreshedAt, setStatusRefreshedAt] = useState('')
  const loadStatus = useCallback(async () => {
    setStatusLoading(true)
    try { setRuntime(await api.urlClassificationStatus()); setStatusRefreshedAt(new Date().toISOString()); setStatusError('') }
    catch (cause) { setStatusError(cause instanceof Error ? cause.message : 'Unable to load AI URL runtime status') }
    finally { setStatusLoading(false) }
  }, [])
  useEffect(() => { void loadStatus() }, [loadStatus, refreshRevision])

  const select = (index: number) => {
    const id = sections[index][0]
    setActive(id)
    document.getElementById(`ai-url-tab-${id}`)?.focus()
  }
  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = index
    if (event.key === 'ArrowRight') next = (index + 1) % sections.length
    else if (event.key === 'ArrowLeft') next = (index - 1 + sections.length) % sections.length
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = sections.length - 1
    else return
    event.preventDefault()
    select(next)
  }

  return <div className="space-y-5">
    <div role="tablist" aria-label="AI URL workspace sections" className="flex gap-1 overflow-x-auto rounded-xl border border-slate-800 bg-[#0b1721] p-1">
      {sections.map(([id, label], index) => <button
        key={id} id={`ai-url-tab-${id}`} type="button" role="tab" aria-selected={active === id}
        aria-controls={`ai-url-panel-${id}`} tabIndex={active === id ? 0 : -1}
        onClick={() => setActive(id)} onKeyDown={(event) => onKeyDown(event, index)}
        className={`min-h-11 shrink-0 rounded-lg px-4 text-sm font-medium transition ${active === id ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'}`}
      >{label}</button>)}
    </div>
    <section id="ai-url-panel-processing" role="tabpanel" aria-labelledby="ai-url-tab-processing" hidden={active !== 'processing'}>
      <div aria-label="AI URL runtime status" className="mb-5 rounded-xl border border-slate-800 bg-[#0b1721] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-sm font-semibold text-slate-100">Runtime and scope</h2><p className="mt-1 text-xs text-slate-500">Read-only status. No endpoint URL, credential, or private key is returned.</p></div><div className="flex items-center gap-3"><span className="text-[11px] text-slate-500">Updated {statusRefreshedAt ? new Date(statusRefreshedAt).toLocaleTimeString() : '—'}</span><button type="button" disabled={statusLoading} onClick={() => void loadStatus()} className="flex min-h-9 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40"><RefreshCw size={14} className={statusLoading ? 'animate-spin' : ''}/>Refresh runtime status</button></div></div>
        {statusError && <div role="alert" className="mt-3 rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{statusError}</div>}
        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{[
          ['Collection', `${runtime.collection.enabled ? 'Enabled' : 'Disabled'} · ${runtime.collection.allowlisted_endpoints} scoped`],
          ['Worker', `${runtime.worker.enabled ? 'Enabled' : 'Disabled'} · ${runtime.jobs.active} active · ${runtime.jobs.queued} queued`],
          ['Evidence', runtime.evidence.status],
          ['Model', runtime.model.configured ? `${runtime.model.model_version} · ${runtime.model.endpoint_protocol}` : 'Not configured'],
        ].map(([label, value]) => <article key={label} className="rounded-lg border border-slate-800 p-3"><div className="text-[11px] uppercase tracking-wider text-slate-500">{label}</div><div className="mt-2 break-words text-sm capitalize text-slate-200">{value}</div></article>)}</div>
      </div>
      <AIUrlProcessing refreshRevision={refreshRevision}/>
    </section>
    <section id="ai-url-panel-reviewed" role="tabpanel" aria-labelledby="ai-url-tab-reviewed" hidden={active !== 'reviewed'}><ReviewedUrlClassifications/></section>
    <section id="ai-url-panel-provider" role="tabpanel" aria-labelledby="ai-url-tab-provider" hidden={active !== 'provider'}><UrlVerdictSettings settings={urlVerdictSettings} onUpdate={onUpdateUrlVerdict}/></section>
    <section id="ai-url-panel-feedback" role="tabpanel" aria-labelledby="ai-url-tab-feedback" hidden={active !== 'feedback'}><AiTrainingFeedback/></section>
  </div>
}
