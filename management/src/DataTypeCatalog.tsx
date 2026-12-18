import { useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, Copy, Database, Globe2, Pencil, Search, Trash2, X } from 'lucide-react'
import type { ChannelPolicy, DataTypeObject } from './types'

type CatalogGroup = { id: string; label: string; items: DataTypeObject[] }
type CatalogSection = { id: string; label: string; items: DataTypeObject[]; groups: CatalogGroup[] }

const sectionOrder = [
  'Personal information', 'Financial information', 'Credentials & secrets', 'Healthcare & PHI',
  'Business & regulated data', 'Intellectual property', 'Technical identifiers', 'Custom data types',
]
const focusRing = 'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300'
const controlClass = `min-h-11 rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 focus:border-teal-300/60 ${focusRing}`

function groupRank(label: string) {
  if (label === 'Global') return -2
  if (label === 'Combined detector groups') return -1
  return 0
}

function buildDataTypeSections(items: DataTypeObject[]): CatalogSection[] {
  const sections = new Map<string, CatalogSection>()
  for (const item of items) {
    const label = item.custom ? 'Custom data types' : item.category || 'Other data types'
    const groupLabel = item.custom
      ? item.category || 'Custom groups'
      : label === 'Personal information' ? item.geography || 'Global' : item.subcategory || 'General'
    let section = sections.get(label)
    if (!section) {
      section = { id: label, label, items: [], groups: [] }
      sections.set(label, section)
    }
    section.items.push(item)
    let group = section.groups.find((candidate) => candidate.label === groupLabel)
    if (!group) {
      group = { id: `${label}::${groupLabel}`, label: groupLabel, items: [] }
      section.groups.push(group)
    }
    group.items.push(item)
  }
  return [...sections.values()].sort((left, right) => {
    const leftRank = sectionOrder.indexOf(left.label)
    const rightRank = sectionOrder.indexOf(right.label)
    return (leftRank < 0 ? sectionOrder.length : leftRank) - (rightRank < 0 ? sectionOrder.length : rightRank) || left.label.localeCompare(right.label)
  }).map((section) => ({
    ...section,
    items: [...section.items].sort((left, right) => left.name.localeCompare(right.name)),
    groups: section.groups.sort((left, right) => groupRank(left.label) - groupRank(right.label) || left.label.localeCompare(right.label))
      .map((group) => ({ ...group, items: [...group.items].sort((left, right) => left.name.localeCompare(right.name)) })),
  }))
}

function matchesQuery(item: DataTypeObject, query: string) {
  if (!query) return true
  return `${item.name} ${item.category} ${item.subcategory} ${item.geography} ${item.detection} ${item.match_categories.join(' ')}`
    .toLowerCase().includes(query)
}

function nodeIDs(sections: CatalogSection[]) {
  return sections.flatMap((section) => [section.id, ...section.groups.map((group) => group.id)])
}

function Disclosure({ label, count, open, onToggle, compact = false }: {
  label: string; count: number; open: boolean; onToggle: () => void; compact?: boolean
}) {
  return <button type="button" aria-expanded={open} onClick={onToggle} className={`flex min-h-10 flex-1 items-center gap-2 rounded-md text-left text-xs font-medium text-slate-300 hover:text-slate-100 ${focusRing} ${compact ? 'px-1' : 'px-2'}`}>
    {open ? <ChevronDown size={14} className="shrink-0 text-slate-500"/> : <ChevronRight size={14} className="shrink-0 text-slate-500"/>}
    <span className="min-w-0 flex-1 truncate">{label}</span><span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] text-slate-500">{count}</span>
  </button>
}

function CatalogCheckbox({ label, checked, indeterminate, onChange }: {
  label: string; checked: boolean; indeterminate?: boolean; onChange: (checked: boolean) => void
}) {
  return <input type="checkbox" aria-label={label} checked={checked} ref={(node) => { if (node) node.indeterminate = indeterminate === true }} onChange={(event) => onChange(event.target.checked)} className={`size-4 shrink-0 accent-teal-300 ${focusRing}`}/>
}

export function DataTypeMultiSelect({ items, selectedIds, onChange }: {
  items: DataTypeObject[]; selectedIds: string[]; onChange: (ids: string[]) => void
}) {
  const [query, setQuery] = useState('')
  const [expanded, setExpanded] = useState<Set<string>>(() => {
    const initial = new Set(['Personal information'])
    const selected = new Set(selectedIds)
    for (const section of buildDataTypeSections(items)) {
      if (section.items.some((item) => selected.has(item.id))) initial.add(section.id)
      for (const group of section.groups) {
        if (group.items.some((item) => selected.has(item.id))) initial.add(group.id)
      }
    }
    return initial
  })
  const needle = query.trim().toLowerCase()
  const visible = useMemo(() => items.filter((item) => matchesQuery(item, needle)), [items, needle])
  const sections = useMemo(() => buildDataTypeSections(visible), [visible])
  const selected = useMemo(() => new Set(selectedIds), [selectedIds])
  const isOpen = (id: string) => Boolean(needle) || expanded.has(id)
  const toggleOpen = (id: string) => setExpanded((current) => {
    const next = new Set(current)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    return next
  })
  const toggleItems = (ids: string[], include: boolean) => {
    const next = new Set(selectedIds)
    for (const id of ids) {
      if (include) next.add(id)
      else next.delete(id)
    }
    onChange(items.filter((item) => next.has(item.id)).map((item) => item.id))
  }
  const checkboxState = (entries: DataTypeObject[]) => {
    const count = entries.filter((item) => selected.has(item.id)).length
    return { checked: entries.length > 0 && count === entries.length, indeterminate: count > 0 && count < entries.length }
  }

  return <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0b1721]">
    <div className="flex flex-wrap items-center gap-3 border-b border-slate-800 p-3">
      <label className="relative min-w-52 flex-1"><span className="sr-only">Search predefined and custom data types</span><Search size={15} className="pointer-events-none absolute left-3 top-3.5 text-slate-500"/><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search name, country, detector, or entity" className={`${controlClass} w-full py-2 pl-9 pr-9 text-xs`}/>{query && <button type="button" aria-label="Clear data type search" onClick={() => setQuery('')} className={`absolute right-1 top-1 grid size-9 place-items-center rounded-md text-slate-500 hover:text-slate-200 ${focusRing}`}><X size={14}/></button>}</label>
      <span className="text-xs text-slate-400">{selectedIds.length} selected</span>
      <button type="button" disabled={!selectedIds.length} onClick={() => onChange([])} className={`min-h-9 rounded-md border border-slate-700 px-3 text-xs text-slate-300 hover:border-teal-300/40 disabled:opacity-40 ${focusRing}`}>Clear selection</button>
    </div>
    <div className="max-h-80 overflow-y-auto p-2">
      {sections.map((section) => {
        const state = checkboxState(section.items)
        return <section key={section.id} className="border-b border-slate-800/60 last:border-0">
          <div className="flex items-center gap-2 px-2"><CatalogCheckbox label={`Select all ${section.label}`} {...state} onChange={(include) => toggleItems(section.items.map((item) => item.id), include)}/><Disclosure label={section.label} count={section.items.length} open={isOpen(section.id)} onToggle={() => toggleOpen(section.id)} compact/></div>
          {isOpen(section.id) && <div className="ml-5 border-l border-slate-800 pl-2">{section.groups.map((group) => {
            const groupState = checkboxState(group.items)
            return <div key={group.id}>
              <div className="flex items-center gap-2 px-2"><CatalogCheckbox label={`Select all ${section.label} ${group.label}`} {...groupState} onChange={(include) => toggleItems(group.items.map((item) => item.id), include)}/><Disclosure label={group.label} count={group.items.length} open={isOpen(group.id)} onToggle={() => toggleOpen(group.id)} compact/></div>
              {isOpen(group.id) && <div className="ml-5 border-l border-slate-800/70 pl-3">{group.items.map((item) => <label key={item.id} title={item.description} className="flex min-h-11 cursor-pointer items-start gap-3 rounded-md px-2 py-2 text-xs text-slate-300 hover:bg-slate-800/50"><CatalogCheckbox label={`Select ${item.name}`} checked={selected.has(item.id)} onChange={(include) => toggleItems([item.id], include)}/><span className="min-w-0"><span className="block font-medium text-slate-200">{item.name}</span><span className="mt-1 block text-[11px] text-slate-500">{item.geography} · {item.detection} · {item.match_categories.join(', ')}</span></span></label>)}</div>}
            </div>
          })}</div>}
        </section>
      })}
      {!sections.length && <p className="p-6 text-center text-xs text-slate-500">No data types match this search.</p>}
    </div>
    <p className="border-t border-slate-800 px-3 py-2 text-[11px] leading-4 text-slate-500">Group checkboxes select every visible child. Selected objects expand into existing detector categories when the policy is signed.</p>
  </div>
}

export function DataTypeCatalogBrowser({ items, policies, pending, onDuplicate, onEdit, onDelete }: {
  items: DataTypeObject[]; policies: ChannelPolicy[]; pending: boolean
  onDuplicate: (item: DataTypeObject) => void; onEdit: (item: DataTypeObject) => void; onDelete: (item: DataTypeObject) => void
}) {
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('all')
  const [geography, setGeography] = useState('all')
  const [engine, setEngine] = useState('all')
  const [selectedId, setSelectedId] = useState('pii')
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(['Personal information', 'Personal information::Global']))
  const categories = useMemo(() => [...new Set(items.map((item) => item.custom ? 'Custom data types' : item.category))].sort(), [items])
  const geographies = useMemo(() => [...new Set(items.filter((item) => !item.custom && item.category === 'Personal information').map((item) => item.geography))].sort((left, right) => groupRank(left) - groupRank(right) || left.localeCompare(right)), [items])
  const engines = useMemo(() => [...new Set(items.map((item) => item.detection))].sort(), [items])
  const needle = query.trim().toLowerCase()
  const visible = useMemo(() => items.filter((item) => {
    const section = item.custom ? 'Custom data types' : item.category
    return matchesQuery(item, needle) && (category === 'all' || section === category) && (geography === 'all' || item.geography === geography) && (engine === 'all' || item.detection === engine)
  }), [items, needle, category, geography, engine])
  const sections = useMemo(() => buildDataTypeSections(visible), [visible])
  const hasFilters = Boolean(needle) || category !== 'all' || geography !== 'all' || engine !== 'all'
  const active = visible.find((item) => item.id === selectedId) || visible[0] || null
  const used = active ? policies.filter((policy) => policy.data_type_ids.includes(active.id)) : []
  const source = active?.source_id ? items.find((item) => item.id === active.source_id) : null
  const isOpen = (id: string) => hasFilters || expanded.has(id)
  const toggleOpen = (id: string) => setExpanded((current) => {
    const next = new Set(current)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    return next
  })
  const clearFilters = () => { setQuery(''); setCategory('all'); setGeography('all'); setEngine('all') }
  const immutable = active ? !active.custom : true

  return <div className="space-y-3">
    <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(160px,0.42fr)_minmax(150px,0.36fr)_minmax(170px,0.42fr)]">
      <label className="relative"><span className="sr-only">Search data type catalog</span><Search size={16} className="pointer-events-none absolute left-3 top-3.5 text-slate-500"/><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search all predefined and custom data types" className={`${controlClass} w-full pl-9 pr-10`}/>{query && <button type="button" aria-label="Clear catalog search" onClick={() => setQuery('')} className={`absolute right-1 top-1 grid size-9 place-items-center rounded-md text-slate-500 hover:text-slate-200 ${focusRing}`}><X size={15}/></button>}</label>
      <label><span className="sr-only">Filter by category</span><select aria-label="Filter by category" value={category} onChange={(event) => setCategory(event.target.value)} className={`${controlClass} w-full`}><option value="all">All categories</option>{categories.map((value) => <option key={value}>{value}</option>)}</select></label>
      <label><span className="sr-only">Filter by geography</span><select aria-label="Filter by geography" value={geography} onChange={(event) => setGeography(event.target.value)} className={`${controlClass} w-full`}><option value="all">All geographies</option>{geographies.map((value) => <option key={value}>{value}</option>)}</select></label>
      <label><span className="sr-only">Filter by detection engine</span><select aria-label="Filter by detection engine" value={engine} onChange={(event) => setEngine(event.target.value)} className={`${controlClass} w-full`}><option value="all">All detection engines</option>{engines.map((value) => <option key={value}>{value}</option>)}</select></label>
    </div>
    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500"><span className="mr-auto">{visible.length} of {items.length} data types · {items.filter((item) => !item.custom).length} predefined · {items.filter((item) => item.custom).length} custom</span><button type="button" onClick={() => setExpanded(new Set(nodeIDs(sections)))} className={`min-h-9 rounded-md border border-slate-700 px-3 hover:border-teal-300/40 ${focusRing}`}>Expand all</button><button type="button" onClick={() => setExpanded(new Set())} className={`min-h-9 rounded-md border border-slate-700 px-3 hover:border-teal-300/40 ${focusRing}`}>Collapse all</button>{hasFilters && <button type="button" onClick={clearFilters} className={`min-h-9 rounded-md border border-teal-300/30 px-3 text-teal-200 ${focusRing}`}>Clear filters</button>}</div>

    <div className="grid overflow-hidden rounded-xl border border-slate-800 bg-[#0b1721] xl:grid-cols-[minmax(320px,0.9fr)_minmax(0,1.1fr)]">
      <div className="min-w-0 border-b border-slate-800 xl:border-b-0 xl:border-r">
        <div className="border-b border-slate-800 px-4 py-3 text-xs font-semibold uppercase tracking-wider text-slate-400">Data type catalog</div>
        <nav aria-label="Predefined and custom data types" className="max-h-[640px] overflow-y-auto p-2">
          {sections.map((section) => <section key={section.id} className="mb-1">
            <Disclosure label={section.label} count={section.items.length} open={isOpen(section.id)} onToggle={() => toggleOpen(section.id)}/>
            {isOpen(section.id) && <div className="ml-3 border-l border-slate-800 pl-2">{section.groups.map((group) => <div key={group.id}>
              <Disclosure label={group.label} count={group.items.length} open={isOpen(group.id)} onToggle={() => toggleOpen(group.id)} compact/>
              {isOpen(group.id) && <div className="ml-3 border-l border-slate-800/70 pl-2">{group.items.map((item) => <button type="button" key={item.id} onClick={() => setSelectedId(item.id)} aria-current={active?.id === item.id ? 'true' : undefined} className={`flex min-h-11 w-full items-center gap-2 rounded-md px-2 py-2 text-left text-xs ${focusRing} ${active?.id === item.id ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'}`}><Database size={13} className="shrink-0 text-slate-600"/><span className="min-w-0 flex-1 truncate">{item.name}</span>{item.custom && <span className="text-[9px] uppercase tracking-wider text-teal-300">Custom</span>}</button>)}</div>}
            </div>)}</div>}
          </section>)}
          {!sections.length && <div className="grid min-h-48 place-items-center p-6 text-center"><div><Globe2 size={24} className="mx-auto text-slate-600"/><p className="mt-3 text-sm text-slate-400">No data types match these filters.</p><button type="button" onClick={clearFilters} className={`mt-4 min-h-10 rounded-lg border border-teal-300/30 px-4 text-xs text-teal-200 ${focusRing}`}>Reset catalog</button></div></div>}
        </nav>
      </div>

      <div className="min-w-0 p-5 sm:p-6">
        {active ? <div className="space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-5">
            <div className="min-w-0"><div className="flex flex-wrap items-center gap-2"><h2 className="text-lg font-semibold text-slate-100">{active.name}</h2><span className={`rounded-full px-2.5 py-1 text-[10px] uppercase tracking-wider ${active.custom ? 'bg-teal-300/10 text-teal-200' : 'bg-slate-800 text-slate-400'}`}>{active.custom ? 'Custom copy' : 'Predefined'}</span></div><p className="mt-2 text-xs text-slate-500">{active.detection}{source ? ` · Copy of ${source.name}` : ''}</p></div>
            <div className="flex flex-wrap gap-2">
              <button type="button" aria-label={`Duplicate ${active.name}`} disabled={pending} onClick={() => onDuplicate(active)} title="Create an editable custom copy" className={`flex min-h-10 items-center gap-2 rounded-lg border border-teal-300/30 px-3 text-xs text-teal-200 hover:bg-teal-300/10 disabled:opacity-40 ${focusRing}`}><Copy size={14}/>Duplicate</button>
              <button type="button" aria-label={`Edit ${active.name}`} disabled={immutable || pending} onClick={() => onEdit(active)} className={`flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-30 ${focusRing}`}><Pencil size={14}/>Edit</button>
              <button type="button" aria-label={`Delete ${active.name}`} disabled={immutable || used.length > 0 || pending} title={used.length ? 'Remove policy references before deletion.' : immutable ? 'Predefined catalog entries are read-only.' : ''} onClick={() => onDelete(active)} className={`grid size-10 place-items-center rounded-lg border border-red-300/25 text-red-200 hover:bg-red-300/10 disabled:opacity-30 ${focusRing}`}><Trash2 size={14}/></button>
            </div>
          </div>
          <div><h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">Description</h3><p className="mt-2 max-w-[70ch] text-sm leading-6 text-slate-300">{active.description || 'No description provided.'}</p></div>
          <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2">
            {[['Category', active.category], ['Geography', active.geography], ['Subcategory', active.subcategory], ['Detection', active.detection], ['Default mode', active.default_mode || 'Not applicable'], ['Last modified', active.updated_at ? new Date(active.updated_at).toLocaleString() : 'Built in']].map(([label, value]) => <div key={label}><dt className="text-[11px] uppercase tracking-wider text-slate-600">{label}</dt><dd className="mt-1 text-xs text-slate-300">{value}</dd></div>)}
          </dl>
          <div><h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">Detector categories</h3><div className="mt-3 flex flex-wrap gap-2">{active.match_categories.map((value) => <code key={value} className="rounded-md border border-slate-700 bg-teal-300/10 px-2.5 py-1.5 text-xs text-teal-200">{value}</code>)}</div><p className="mt-3 text-xs leading-5 text-slate-500">These existing detector categories are expanded into signed DLP policies. This catalog does not create a new recognition engine.</p></div>
          <div><h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">Where used</h3>{used.length ? <div className="mt-3 flex flex-wrap gap-2">{used.map((policy) => <span key={policy.id} className="rounded-full bg-slate-800 px-3 py-1.5 text-xs text-slate-300">{policy.name}</span>)}</div> : <p className="mt-2 text-xs text-slate-500">No rules associated yet.</p>}</div>
          {immutable && <p className="border-t border-slate-800 pt-4 text-xs leading-5 text-slate-500">Predefined entries are shared and read-only. Choose Duplicate to create an independent editable copy.</p>}
        </div> : <div className="grid min-h-72 place-items-center text-center text-sm text-slate-500">Select a data type to view its details.</div>}
      </div>
    </div>
  </div>
}
