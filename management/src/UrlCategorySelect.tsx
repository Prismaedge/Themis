import { useMemo, useState } from 'react'
import { Search, X } from 'lucide-react'
import { categoriesForSelection, urlCategoryCatalog, urlCategoryGroups } from './urlCategoryCatalog'

export function UrlCategorySelect({ selected, onChange, excludedIds = [] }: { selected: string[]; onChange: (values: string[]) => void; excludedIds?: string[] }) {
  const [query, setQuery] = useState('')
  const items = useMemo(() => {
    const excluded = new Set(excludedIds)
    return categoriesForSelection(selected).filter((item) => !excluded.has(item.id))
  }, [selected, excludedIds])
  const selectedSet = new Set(selected.map((item) => item.toLowerCase()))
  const needle = query.trim().toLowerCase()
  const visible = items.filter((item) => !needle || `${item.id} ${item.label} ${item.group} ${item.description}`.toLowerCase().includes(needle))
  const toggle = (id: string, checked: boolean) => {
    const next = new Set(selectedSet)
    if (checked) next.add(id)
    else next.delete(id)
    onChange([...next])
  }
  return <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0b1721]" aria-label="URL categories">
    <div className="space-y-3 border-b border-slate-800 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3"><div><div className="text-sm font-medium text-slate-200">Available URL labels</div><p className="mt-1 text-xs leading-5 text-slate-500">{urlCategoryCatalog.length} canonical labels. The configured verdict provider must return selected IDs or supported aliases; selection alone does not create provider coverage. Common aliases include betting → gambling and pornography → adult_content.</p></div><span className="rounded-full bg-teal-300/10 px-3 py-1 text-xs text-teal-200">{selectedSet.size} selected</span></div>
      <div className="flex gap-2"><label className="relative flex-1"><span className="sr-only">Search URL categories</span><Search size={16} className="pointer-events-none absolute left-3 top-3.5 text-slate-500"/><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search phishing, gambling, adult content, file sharing…" className="min-h-11 w-full rounded-lg border border-slate-700 bg-[#0a151e] pl-9 pr-3 text-sm text-slate-200 focus:border-teal-300/60 focus:outline-none"/></label><button type="button" disabled={!selectedSet.size} onClick={() => onChange([])} className="flex min-h-11 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40"><X size={14}/>Clear</button></div>
    </div>
    <div className="max-h-96 space-y-4 overflow-y-auto p-3">
      {urlCategoryGroups.map((group) => {
        const groupItems = visible.filter((item) => item.group === group)
        if (!groupItems.length) return null
        return <fieldset key={group} className="space-y-2"><legend className="px-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">{group} <span className="font-normal">({groupItems.length})</span></legend><div className="grid gap-2 lg:grid-cols-2">{groupItems.map((item) => <label key={item.id} className={`flex min-h-16 cursor-pointer items-start gap-3 rounded-lg border px-3 py-3 ${selectedSet.has(item.id) ? 'border-teal-300/50 bg-teal-300/[0.07]' : 'border-slate-800 hover:border-slate-600'}`}><input type="checkbox" aria-label={`URL category ${item.label}`} checked={selectedSet.has(item.id)} onChange={(event) => toggle(item.id, event.target.checked)} className="mt-1 size-4 shrink-0 accent-teal-300"/><span className="min-w-0"><span className="block text-sm font-medium text-slate-200">{item.label}</span><span className="mt-0.5 block break-all font-mono text-[11px] text-teal-200/70">{item.id}</span><span className="mt-1 block text-xs leading-4 text-slate-500">{item.description}</span></span></label>)}</div></fieldset>
      })}
      {!visible.length && <p className="p-8 text-center text-sm text-slate-500">No available labels match this search.</p>}
    </div>
  </div>
}
