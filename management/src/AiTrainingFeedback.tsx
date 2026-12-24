import { useCallback, useEffect, useState } from 'react'
import { Download, GraduationCap, RefreshCw } from 'lucide-react'
import { api } from './api'
import type { AITrainingFeedbackAudit, AITrainingFeedbackEntry, AITrainingFeedbackList, ReviewedUrlEntry } from './types'
import { UrlCategorySelect } from './UrlCategorySelect'

const empty: AITrainingFeedbackList = { schema_version: 1, revision: 0, dataset_revision: 0, entries: [] }
const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200'

export function AiTrainingFeedback() {
  const [reviewed, setReviewed] = useState<ReviewedUrlEntry[]>([])
  const [data, setData] = useState<AITrainingFeedbackList>(empty), [audit, setAudit] = useState<AITrainingFeedbackAudit[]>([])
  const [source, setSource] = useState(''), [categories, setCategories] = useState<string[]>([]), [rationale, setRationale] = useState('')
  const [filter, setFilter] = useState('all'), [pending, setPending] = useState(false), [error, setError] = useState(''), [notice, setNotice] = useState('')
  const load = useCallback(async () => {
    const [urls, feedback, history] = await Promise.all([api.reviewedUrls(), api.aiTrainingFeedback(), api.aiTrainingFeedbackAudit()])
    setReviewed(urls.entries); setData(feedback); setAudit(history.audit)
  }, [])
  useEffect(() => { void load().catch((cause) => setError(cause instanceof Error ? cause.message : 'Unable to load AI feedback')) }, [load])
  useEffect(() => {
    if (!source && reviewed.length) { setSource(reviewed[0].id); setCategories(reviewed[0].categories) }
  }, [reviewed, source])
  const choose = (id: string) => {
    setSource(id)
    setCategories(reviewed.find((entry) => entry.id === id)?.categories || [])
  }
  const run = async (operation: () => Promise<unknown>, message: string) => {
    setPending(true); setError(''); setNotice('')
    try { await operation(); setNotice(message) }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'AI feedback operation failed') }
    finally { await load().catch(() => undefined); setPending(false) }
  }
  const download = () => void run(async () => {
    const result = await api.exportAITrainingFeedback(), url = URL.createObjectURL(result.blob), anchor = document.createElement('a')
    try { anchor.href = url; anchor.download = result.filename; document.body.appendChild(anchor); anchor.click() }
    finally { anchor.remove(); URL.revokeObjectURL(url) }
  }, 'Approved dataset exported.')
  const entries = data.entries.filter((entry) => filter === 'all' || entry.status === filter)
  return <section aria-label="AI URL training feedback" className="space-y-5 rounded-xl border border-slate-800 p-5">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><GraduationCap size={17} className="text-teal-300"/>AI URL training feedback</h3><p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">AI feedback does not change enforcement. Dataset approval does not start training. Only separately approved records enter the offline export.</p></div><button type="button" aria-label="Reload AI feedback" disabled={pending} onClick={() => void run(async () => undefined, 'AI feedback reloaded.')} className="grid size-10 place-items-center rounded-lg border border-slate-700"><RefreshCw size={15}/></button></div>
    <div className="grid gap-2 rounded-lg border border-slate-800 p-3 text-xs text-slate-400 sm:grid-cols-2"><span>Registry revision: {data.revision}</span><span>Dataset revision: {data.dataset_revision}</span></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {notice && <div role="status" className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-sm text-teal-200">{notice}</div>}
    <div className="space-y-4 rounded-lg border border-slate-800 p-4"><h4 className="text-sm font-medium text-slate-200">Submit corrected or confirmed categories</h4>
      <label className="block text-xs text-slate-400">Reviewed source<select aria-label="AI feedback reviewed source" value={source} onChange={(event) => choose(event.target.value)} className={inputClass}>{reviewed.map((entry) => <option key={entry.id} value={entry.id}>{entry.host} · {entry.status} · revision {entry.revision}</option>)}</select></label>
      <UrlCategorySelect selected={categories} onChange={setCategories} excludedIds={['unknown', 'uncategorized']}/>
      <label className="block text-xs text-slate-400">Required rationale<input value={rationale} maxLength={500} onChange={(event) => setRationale(event.target.value)} className={inputClass}/></label>
      <button type="button" disabled={pending || !source || !categories.length || !rationale.trim()} onClick={() => void run(async () => { await api.createAITrainingFeedback({ source_entry_id: source, corrected_categories: categories, rationale }); setRationale('') }, 'AI feedback submitted for separate dataset review.')} className="min-h-10 rounded-lg bg-teal-300 px-4 text-xs font-semibold text-[#082023] disabled:opacity-40">Submit AI feedback</button>
    </div>
    <div className="flex flex-wrap items-center justify-between gap-3"><select aria-label="Filter AI feedback status" value={filter} onChange={(event) => setFilter(event.target.value)} className="min-h-10 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs"><option value="all">All statuses</option>{['pending','approved','rejected','revoked'].map((status) => <option key={status}>{status}</option>)}</select><button type="button" disabled={pending} onClick={download} className="flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs"><Download size={14}/>Export approved dataset</button></div>
    <div className="divide-y divide-slate-800">{entries.map((entry: AITrainingFeedbackEntry) => <article key={entry.id} className="grid gap-3 py-4 lg:grid-cols-[1fr_auto]"><div><div className="flex flex-wrap items-center gap-2"><span className="font-mono text-sm text-slate-100">{entry.host}</span><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase text-slate-400">{entry.status}</span><span className="text-[10px] text-teal-200">{entry.feedback_kind}</span></div><p className="mt-1 text-xs text-teal-200">{entry.previous_categories.join(', ')} → {entry.corrected_categories.join(', ')}</p><p className="mt-1 text-xs text-slate-500">Source revision {entry.source_revision} · {entry.rationale}</p></div><div className="flex flex-wrap gap-2">{entry.status === 'pending' && <><button type="button" disabled={pending} onClick={() => void run(() => api.updateAITrainingFeedback(entry.id, 'approve'), `${entry.host} approved for dataset export.`)} className="min-h-9 rounded bg-teal-300 px-3 text-xs text-[#082023]">Approve for dataset</button><button type="button" disabled={pending} onClick={() => void run(() => api.updateAITrainingFeedback(entry.id, 'reject'), `${entry.host} feedback rejected.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Reject</button></>}{entry.status === 'approved' && <button type="button" disabled={pending} onClick={() => void run(() => api.updateAITrainingFeedback(entry.id, 'revoke'), `${entry.host} revoked from future exports.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Revoke from dataset</button>}</div></article>)}{!entries.length && <p className="py-6 text-sm text-slate-500">No AI feedback matches this filter.</p>}</div>
    <details className="rounded-lg border border-slate-800 p-4"><summary className="cursor-pointer text-sm text-slate-300">AI feedback audit ({audit.length})</summary><div className="mt-3 max-h-80 space-y-2 overflow-y-auto">{audit.map((item) => <p key={item.id} className="text-xs text-slate-500">{item.occurred_at} · {item.actor} · {item.action} · {item.host} · registry {item.revision} · dataset {item.dataset_revision}</p>)}</div></details>
  </section>
}
