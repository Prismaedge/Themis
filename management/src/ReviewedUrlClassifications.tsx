import { useCallback, useEffect, useState } from 'react'
import { RefreshCw, ShieldCheck, Upload } from 'lucide-react'
import { api } from './api'
import type { ReviewedUrlAudit, ReviewedUrlEntry, ReviewedUrlList } from './types'
import { UrlCategorySelect } from './UrlCategorySelect'

const excludedReviewLabels = ['unknown', 'uncategorized']
const empty: ReviewedUrlList = { revision: 0, updated_at: '', entries: [], publication: { published_revision: 0, status: 'never', error_class: '', updated_at: '' } }
const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200'

export function ReviewedUrlClassifications() {
  const [data, setData] = useState<ReviewedUrlList>(empty)
  const [audit, setAudit] = useState<ReviewedUrlAudit[]>([])
  const [editing, setEditing] = useState<ReviewedUrlEntry>()
  const [url, setURL] = useState(''), [categories, setCategories] = useState<string[]>([]), [comment, setComment] = useState('')
  const [allowInternal, setAllowInternal] = useState(false), [filter, setFilter] = useState('all')
  const [fileName, setFileName] = useState(''), [csv, setCSV] = useState('')
  const [pending, setPending] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('')
  const load = useCallback(async () => {
    const [list, history] = await Promise.all([api.reviewedUrls(), api.reviewedUrlAudit()])
    setData(list); setAudit(history.audit)
  }, [])
  useEffect(() => { void load().catch((cause) => setError(cause instanceof Error ? cause.message : 'Unable to load reviewed URLs')) }, [load])
  const reset = () => { setEditing(undefined); setURL(''); setCategories([]); setComment(''); setAllowInternal(false) }
  const run = async (operation: () => Promise<unknown>, message: string) => {
    setPending('action'); setError(''); setNotice('')
    try { await operation(); setNotice(message) }
    catch (cause) {
      const typed = cause as Error & { details?: { row_errors?: { row: number; message: string }[] } }
      setError(`${typed.message}${typed.details?.row_errors?.length ? `: ${typed.details.row_errors.map((item) => `row ${item.row} ${item.message}`).join('; ')}` : ''}`)
    } finally { await load().catch(() => undefined); setPending('') }
  }
  const save = () => void run(async () => {
    if (editing) await api.updateReviewedUrl(editing.id, { action: 'edit', categories, comment })
    else await api.createReviewedUrl({ url, categories, comment, allow_internal: allowInternal })
    reset()
  }, editing ? 'Pending classification updated.' : 'Classification submitted for review.')
  const edit = (entry: ReviewedUrlEntry) => { setEditing(entry); setURL(entry.host); setCategories(entry.categories); setComment(entry.comment) }
  const entries = data.entries.filter((entry) => filter === 'all' || entry.status === filter)
  return <section aria-label="Reviewed URL classifications" className="space-y-5 rounded-xl border border-slate-800 p-5">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><ShieldCheck size={17} className="text-teal-300"/>Reviewed URL classifications</h3><p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">Host-only custom labels require approval before publication. Reviewed categories add evidence; they never suppress UT1 or phishing verdicts.</p></div><button type="button" disabled={pending !== ''} onClick={() => void run(() => api.reconcileReviewedUrls(), 'Current approved snapshot reconciled.')} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-slate-300">Reconcile provider</button></div>
    <div className="grid gap-2 rounded-lg border border-slate-800 p-3 text-xs text-slate-400 sm:grid-cols-3"><span>Revision: {data.revision}</span><span>Published: {data.publication.published_revision}</span><span>Status: {data.publication.status}{data.publication.error_class ? ` · ${data.publication.error_class}` : ''}</span></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {notice && <div role="status" className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-sm text-teal-200">{notice}</div>}
    <div className="space-y-4 rounded-lg border border-slate-800 p-4"><h4 className="text-sm font-medium text-slate-200">{editing ? `Edit pending ${editing.host}` : 'Submit a URL for review'}</h4>
      <label className="block text-xs text-slate-400">Destination URL<input value={url} disabled={Boolean(editing)} onChange={(event) => setURL(event.target.value)} placeholder="https://bet.hkjc.com/" className={inputClass}/></label>
      <UrlCategorySelect selected={categories} onChange={setCategories} excludedIds={excludedReviewLabels}/>
      <label className="block text-xs text-slate-400">Review comment<input value={comment} maxLength={500} onChange={(event) => setComment(event.target.value)} className={inputClass}/></label>
      {!editing && <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={allowInternal} onChange={(event) => setAllowInternal(event.target.checked)} className="size-4 accent-teal-300"/>Allow a single-label internal hostname explicitly</label>}
      <div className="flex gap-2"><button type="button" disabled={pending !== '' || !url || !categories.length} onClick={save} className="min-h-10 rounded-lg bg-teal-300 px-4 text-xs font-semibold text-[#082023] disabled:opacity-40">{editing ? 'Save pending edit' : 'Submit for review'}</button>{editing && <button type="button" onClick={reset} className="min-h-10 rounded-lg border border-slate-700 px-4 text-xs">Cancel edit</button>}</div>
    </div>
    <div className="space-y-3 rounded-lg border border-slate-800 p-4"><h4 className="flex items-center gap-2 text-sm font-medium text-slate-200"><Upload size={15}/>Atomic CSV import</h4><p className="text-xs text-slate-500">url,categories,comment · separate multiple labels with | · all rows become pending or none are imported.</p><input type="file" accept=".csv,text/csv" onChange={async (event) => { const file = event.target.files?.[0]; if (!file) return; if (file.size > 1048576) { setError('CSV import exceeds 1 MiB'); return } setFileName(file.name); setCSV(await file.text()) }} className="text-xs text-slate-300"/><button type="button" disabled={!csv || pending !== ''} onClick={() => void run(async () => { await api.importReviewedUrls(csv, allowInternal); setCSV(''); setFileName('') }, 'CSV rows imported as pending; review before publication.')} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs disabled:opacity-40">Import {fileName || 'CSV'}</button></div>
    <div className="flex items-center justify-between gap-3"><select aria-label="Filter reviewed URL status" value={filter} onChange={(event) => setFilter(event.target.value)} className="min-h-10 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs"><option value="all">All statuses</option>{['pending','approved','rejected','revoked'].map((status) => <option key={status}>{status}</option>)}</select><button type="button" aria-label="Reload reviewed URLs" onClick={() => void load()} className="grid size-10 place-items-center rounded-lg border border-slate-700"><RefreshCw size={15}/></button></div>
    <div className="divide-y divide-slate-800">{entries.map((entry) => <article key={entry.id} className="grid gap-3 py-4 lg:grid-cols-[1fr_auto]"><div><div className="flex flex-wrap items-center gap-2"><span className="font-mono text-sm text-slate-100">{entry.host}</span><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase text-slate-400">{entry.status}</span></div><p className="mt-1 text-xs text-teal-200">{entry.categories.join(', ')}</p><p className="mt-1 text-xs text-slate-500">{entry.source} · revision {entry.revision} · {entry.comment || 'No comment'}</p></div><div className="flex flex-wrap gap-2">{entry.status === 'pending' && <><button type="button" onClick={() => edit(entry)} className="min-h-9 rounded border border-slate-700 px-3 text-xs">Edit</button><button type="button" onClick={() => void run(() => api.updateReviewedUrl(entry.id, { action: 'approve' }), `${entry.host} approved and published.`) } className="min-h-9 rounded bg-teal-300 px-3 text-xs text-[#082023]">Approve</button><button type="button" onClick={() => void run(() => api.updateReviewedUrl(entry.id, { action: 'reject' }), `${entry.host} rejected.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Reject</button></>}{entry.status === 'approved' && <button type="button" onClick={() => void run(() => api.updateReviewedUrl(entry.id, { action: 'revoke' }), `${entry.host} revoked and republished.`)} className="min-h-9 rounded border border-red-400/30 px-3 text-xs text-red-200">Revoke</button>}</div></article>)}{!entries.length && <p className="py-6 text-sm text-slate-500">No reviewed classifications match this filter.</p>}</div>
    <details className="rounded-lg border border-slate-800 p-4"><summary className="cursor-pointer text-sm text-slate-300">Audit history ({audit.length})</summary><div className="mt-3 max-h-80 space-y-2 overflow-y-auto">{audit.map((item) => <p key={item.id} className="text-xs text-slate-500">{item.occurred_at} · {item.actor} · {item.action} · {item.host} · revision {item.revision}</p>)}</div></details>
  </section>
}
