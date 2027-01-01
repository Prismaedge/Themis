import { useCallback, useEffect, useMemo, useState } from 'react'
import { Bot, Check, RefreshCw, Search, ShieldCheck, X } from 'lucide-react'
import { api } from './api'
import type { UrlCandidateList, UrlClassificationJobList, UrlClassificationSuggestion } from './types'
import { Drawer, Empty } from './components/UI'
import { UrlCategorySelect } from './UrlCategorySelect'
import { hasReviewRationale } from './aiUrlReviewValidation'

const emptyCandidates: UrlCandidateList = { revision: 0, entries: [] }
const emptyJobs: UrlClassificationJobList = { revision: 0, entries: [], suggestions: [] }
const activeJobs = new Set(['pending', 'fetching', 'analyzing'])

function StatePill({ value }: { value: string }) {
  const label = value || 'not_run'
  const style = ['approved', 'suggested', 'published', 'success', 'resolved'].includes(label)
    ? 'border-teal-300/25 bg-teal-300/10 text-teal-200'
    : ['failed', 'rejected', 'timeout', 'fetch_failed', 'fetch_forbidden', 'model_unavailable', 'invalid_response'].includes(label)
      ? 'border-red-400/25 bg-red-400/10 text-red-200'
      : ['pending', 'fetching', 'analyzing', 'abstained'].includes(label)
        ? 'border-amber-300/25 bg-amber-300/10 text-amber-200'
        : 'border-slate-700 bg-slate-800/70 text-slate-400'
  return <span className={`inline-flex whitespace-nowrap rounded-full border px-2.5 py-1 text-[10px] font-medium uppercase tracking-wider ${style}`}>{label.replaceAll('_', ' ')}</span>
}

function date(value: string) {
  return value ? new Date(value).toLocaleString() : '—'
}

export function AIUrlProcessing({ refreshRevision }: { refreshRevision: number }) {
  const [candidates, setCandidates] = useState<UrlCandidateList>(emptyCandidates)
  const [jobs, setJobs] = useState<UrlClassificationJobList>(emptyJobs)
  const [selected, setSelected] = useState<UrlClassificationSuggestion>()
  const [categories, setCategories] = useState<string[]>([])
  const [rationale, setRationale] = useState('')
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(true)
  const [pending, setPending] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [refreshedAt, setRefreshedAt] = useState('')

  const load = useCallback(async ({ preserveError = false }: { preserveError?: boolean } = {}) => {
    setLoading(true)
    try {
      const [candidateList, jobList] = await Promise.all([api.urlCandidates(), api.urlClassificationJobs()])
      setCandidates(candidateList); setJobs(jobList); setRefreshedAt(new Date().toISOString()); if (!preserveError) setError('')
      setSelected((current) => current ? jobList.suggestions.find((entry) => entry.suggestion_id === current.suggestion_id) || current : current)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to load AI URL processing') }
    finally { setLoading(false) }
  }, [])
  useEffect(() => { void load() }, [load, refreshRevision])

  const openReview = (suggestion: UrlClassificationSuggestion) => {
    setSelected(suggestion); setCategories(suggestion.categories); setRationale(suggestion.rationale); setError(''); setNotice('')
  }
  const runReview = async (input: Parameters<typeof api.reviewUrlSuggestion>[1]) => {
    if (!selected) return
    setPending(selected.suggestion_id); setError(''); setNotice('')
    try {
      const result = await api.reviewUrlSuggestion(selected.suggestion_id, input)
      setNotice(input.action === 'approve' ? `${result.host} approved; reviewed publication ${result.publication_status || 'pending'}.` : `${result.host} suggestion rejected without publication.`)
      setSelected(undefined)
      await load()
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'AI URL review failed'); await load({ preserveError: true }) }
    finally { setPending('') }
  }

  const needle = query.trim().toLowerCase()
  const visibleCandidates = useMemo(() => candidates.entries.filter((entry) => !needle || entry.host.includes(needle)), [candidates, needle])
  const visibleJobs = useMemo(() => jobs.entries.filter((entry) => !needle || entry.host.includes(needle)), [jobs, needle])
  const candidateStates = new Map(candidates.entries.map((entry) => [entry.candidate_id, entry.state]))
  const suggestions = new Map(jobs.suggestions.map((entry) => [entry.job_id, entry]))
  const awaiting = jobs.suggestions.filter((entry) => entry.status === 'suggested').length
  const failed = jobs.entries.filter((entry) => entry.state === 'failed').length

  return <div className="space-y-5">
    <section className="rounded-xl border border-teal-300/20 bg-teal-300/[0.04] p-4">
      <div className="flex items-start gap-3"><Bot className="mt-0.5 shrink-0 text-teal-200" size={19}/><div><h2 className="text-sm font-semibold text-slate-100">Verified-unknown URL processing</h2><p className="mt-1 text-xs leading-5 text-slate-400">Only authenticated endpoint lookups with a verified provider-unknown result become candidates. Static evidence and model analysis run asynchronously. Provider-unknown events are not AI jobs; use the queue below to see what the AI engine is actually processing.</p></div></div>
    </section>

    <section aria-label="AI URL processing summary" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {[
        ['Unknown candidates', candidates.entries.filter((entry) => !['resolved', 'expired'].includes(entry.state)).length],
        ['Active AI jobs', jobs.entries.filter((entry) => activeJobs.has(entry.state)).length],
        ['Awaiting human review', awaiting],
        ['Failed jobs', failed],
      ].map(([label, value]) => <article key={label} className="rounded-xl border border-slate-800 bg-[#0b1721] p-4"><div className="text-2xl font-semibold text-slate-100">{value}</div><div className="mt-1 text-xs text-slate-500">{label}</div></article>)}
    </section>

    <div className="flex flex-wrap items-center justify-between gap-3">
      <label className="relative min-w-60 flex-1 sm:max-w-md"><span className="sr-only">Filter AI URL hosts</span><Search size={16} className="pointer-events-none absolute left-3 top-3.5 text-slate-500"/><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter candidate hosts…" className="min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] pl-9 pr-3 text-sm text-slate-200"/></label>
      <div className="flex items-center gap-3"><span className="text-[11px] text-slate-500">Updated {refreshedAt ? new Date(refreshedAt).toLocaleTimeString() : '—'}</span><button type="button" disabled={loading} onClick={() => void load()} className="flex min-h-11 items-center gap-2 rounded-lg border border-slate-700 px-4 text-xs text-slate-300 disabled:opacity-40"><RefreshCw size={15} className={loading ? 'animate-spin' : ''}/>Refresh processing state</button></div>
    </div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {notice && <div role="status" className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-sm text-teal-200">{notice}</div>}

    <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#0b1721]">
      <header className="border-b border-slate-800 px-5 py-4"><h2 className="text-sm font-semibold text-slate-100">Unknown URL candidates</h2><p className="mt-1 text-xs text-slate-500">Host-only, deduplicated records. Endpoint identities and associations are not exposed here.</p></header>
      <div className="overflow-x-auto"><table className="w-full min-w-[900px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500">{['Host', 'Candidate state', 'Occurrences', 'Endpoints', 'Attempts', 'Error class', 'Last verified unknown'].map((label) => <th key={label} className="px-4 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{visibleCandidates.map((entry) => <tr key={entry.candidate_id} className="border-t border-slate-800/70"><td className="px-4 py-3 font-mono text-xs text-slate-200">{entry.host}</td><td className="px-4 py-3"><StatePill value={entry.state}/></td><td className="px-4 py-3 text-xs text-slate-400">{entry.occurrence_count}</td><td className="px-4 py-3 text-xs text-slate-400">{entry.endpoint_count}</td><td className="px-4 py-3 text-xs text-slate-400">{entry.attempts} / 3</td><td className="px-4 py-3 text-xs text-slate-400">{entry.last_error_class || '—'}</td><td className="px-4 py-3 text-xs text-slate-400">{date(entry.last_verified_unknown_at)}</td></tr>)}</tbody></table>{!visibleCandidates.length && <Empty>No verified-unknown candidates match this view. Candidate collection remains disabled until explicitly enabled.</Empty>}</div>
    </section>

    <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#0b1721]">
      <header className="border-b border-slate-800 px-5 py-4"><h2 className="text-sm font-semibold text-slate-100">AI analysis jobs</h2><p className="mt-1 text-xs text-slate-500">Approval is the only action that publishes. Rejection, abstention, failure, and model confidence never change operational verdicts.</p></header>
      <div className="overflow-x-auto"><table className="w-full min-w-[1350px] text-left text-sm"><thead><tr className="text-[11px] uppercase tracking-wider text-slate-500">{['Host', 'Candidate state', 'Job state', 'Fetch state', 'Model state', 'Attempts', 'Error class', 'Suggested category', 'Publication', 'Review'].map((label) => <th key={label} className="px-4 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{visibleJobs.map((job) => {
        const suggestion = suggestions.get(job.job_id)
        return <tr key={job.job_id} className="border-t border-slate-800/70"><td className="px-4 py-3 font-mono text-xs text-slate-200">{job.host}</td><td className="px-4 py-3"><StatePill value={candidateStates.get(job.candidate_id) || 'unknown'}/></td><td className="px-4 py-3"><StatePill value={job.state}/></td><td className="px-4 py-3"><StatePill value={job.fetch_state}/></td><td className="px-4 py-3"><StatePill value={job.model_state}/></td><td className="px-4 py-3 text-xs text-slate-400">{job.attempts} / 3</td><td className="px-4 py-3 text-xs text-slate-400">{job.error_class || job.cancellation_reason || '—'}</td><td className="px-4 py-3"><div className="flex flex-wrap gap-1">{suggestion?.categories.length ? suggestion.categories.map((category) => <StatePill key={category} value={category}/>) : <StatePill value={suggestion?.decision === 'abstain' ? 'abstained' : 'not_available'}/>}</div></td><td className="px-4 py-3"><StatePill value={suggestion?.publication_status || 'not_published'}/></td><td className="px-4 py-3">{suggestion && <button type="button" onClick={() => openReview(suggestion)} className="min-h-9 rounded-lg border border-slate-700 px-3 text-xs text-slate-200">{suggestion.status === 'suggested' ? 'Review suggestion' : 'View review'}</button>}</td></tr>
      })}</tbody></table>{!visibleJobs.length && <Empty>No AI analysis jobs match this view. Deterministic unknown event labels do not create jobs unless candidate collection and the worker are enabled.</Empty>}</div>
    </section>

    {selected && <Drawer title={`AI suggestion · ${selected.host}`} onClose={() => !pending && setSelected(undefined)}><div className="space-y-5">
      <div className="flex flex-wrap gap-2"><StatePill value={selected.status}/><StatePill value={selected.analysis_mode}/><StatePill value={selected.publication_status || 'not_published'}/></div>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      <dl className="grid grid-cols-2 gap-4 text-xs"><div><dt className="text-slate-500">Model</dt><dd className="mt-1 break-words text-slate-300">{selected.model_version}</dd></div><div><dt className="text-slate-500">Skill</dt><dd className="mt-1 text-slate-300">{selected.skill_id} {selected.skill_version}</dd></div><div><dt className="text-slate-500">Evidence SHA-256</dt><dd className="mt-1 break-all font-mono text-slate-300">{selected.evidence_content_sha256}</dd></div><div><dt className="text-slate-500">Confidence basis</dt><dd className="mt-1 text-slate-300">{selected.confidence} · {selected.confidence_basis}</dd></div></dl>
      <p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs leading-5 text-amber-100">Model output is untrusted and confidence is not a publication threshold. Verify the host and evidence independently. Approval is the only action that publishes.</p>
      <section aria-label="Product identity" className="rounded-lg border border-slate-800 p-4"><h3 className="text-xs font-semibold text-slate-200">Product identity</h3>{selected.product_identity ? <div className="mt-3 space-y-3 text-xs"><dl className="grid grid-cols-2 gap-4"><div><dt className="text-slate-500">Product</dt><dd className="mt-1 text-slate-300">{selected.product_identity.product_name || 'Unknown'} · {selected.product_identity.product_type}</dd></div><div><dt className="text-slate-500">AI role</dt><dd className="mt-1 text-slate-300">{selected.product_identity.ai_role.replaceAll('_', ' ')}</dd></div><div><dt className="text-slate-500">Identity confidence</dt><dd className="mt-1 text-slate-300">{selected.product_identity.confidence} · {selected.product_identity.confidence_basis}</dd></div></dl>{selected.product_identity.evidence_summary.length > 0 && <ul className="list-disc space-y-1 pl-4 text-slate-400">{selected.product_identity.evidence_summary.slice(0, 4).map((item, index) => <li key={`${index}-${item.slice(0, 24)}`}>{item}</li>)}</ul>}</div> : <p className="mt-2 text-xs text-slate-500">Not recorded in this suggestion.</p>}</section>
      {selected.abstention_reason === 'ai_centrality_not_supported' && <p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs text-amber-100">AI centrality not supported. The model did not establish AI as the core product.</p>}
      {selected.status === 'suggested' ? <>
        <UrlCategorySelect selected={categories} onChange={setCategories} excludedIds={['unknown', 'uncategorized']}/>
        <label className="block text-xs font-medium text-slate-400">Required reviewer rationale<input required value={rationale} maxLength={500} onChange={(event) => setRationale(event.target.value)} placeholder="Human verification basis or rejection reason" className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200"/></label>
        <p className="text-xs text-slate-500">A non-empty human review rationale is required for both approval and rejection.</p>
        <div className="flex flex-wrap justify-end gap-3 border-t border-slate-800 pt-5"><button type="button" disabled={Boolean(pending) || !hasReviewRationale(rationale)} onClick={() => void runReview({ action: 'reject', rationale })} className="flex min-h-11 items-center gap-2 rounded-lg border border-red-400/30 px-4 text-sm text-red-200 disabled:opacity-40"><X size={16}/>{pending ? 'Submitting…' : 'Reject without publication'}</button><button type="button" disabled={Boolean(pending) || !categories.length || !hasReviewRationale(rationale)} onClick={() => void runReview({ action: 'approve', corrected_categories: categories, rationale })} className="flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:opacity-40"><Check size={16}/>{pending ? 'Submitting…' : 'Approve & publish'}</button></div>
      </> : <div className="rounded-lg border border-slate-800 p-4 text-sm text-slate-400"><ShieldCheck className="mb-2 text-teal-300" size={18}/>{selected.decision === 'abstain' ? 'The model abstained. No categories can be approved from this result.' : `${selected.status} by ${selected.reviewer || 'reviewer'} · ${date(selected.reviewed_at)}`}<p className="mt-2 text-xs">{selected.rationale || 'No reviewer rationale recorded.'}</p></div>}
    </div></Drawer>}
  </div>
}
