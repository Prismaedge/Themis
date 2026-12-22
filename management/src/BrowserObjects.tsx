import { useState } from 'react'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import type { api } from './api'
import { Drawer } from './components/UI'
import { DataTypeCatalogBrowser } from './DataTypeCatalog'
import type { BrowserObjectInput, BrowserObjectKind, BrowserObjects, ChannelPolicy, DataTypeObject, FileProfile, InternalAsset } from './types'

type Editable = InternalAsset | FileProfile | DataTypeObject
type SaveInput = Parameters<typeof api.saveBrowserObject>[1]

const copy = {
  'internal-assets': { title: 'Internal Assets', add: 'Add Asset', description: 'Named domains, URLs, and IP entries that expand into signed policy destinations.' },
  'file-profiles': { title: 'File Profiles', add: 'Create New', description: 'Reusable file-type, size-limit, and inspection-failure controls. Emulation remains unavailable until a real emulation service is integrated.' },
  'data-types': { title: 'Data Types Manager', add: 'Create Group', description: 'Browse predefined PII by geography and category, or create editable groups of existing detector categories.' },
}

function usedIn(kind: BrowserObjectKind, id: string, policies: ChannelPolicy[]) {
  return policies.filter((policy) => kind === 'internal-assets' ? policy.internal_asset_ids.includes(id) : kind === 'data-types' ? policy.data_type_ids.includes(id) : policy.file_profile_id === id)
}

function FailureChoice({ label, value, onChange }: { label: string; value: 'allow' | 'block'; onChange: (value: 'allow' | 'block') => void }) {
  return <label className="block text-xs font-medium text-slate-400">{label}<select value={value} onChange={(event) => onChange(event.target.value as 'allow' | 'block')} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200"><option value="allow">Open — allow without completed inspection</option><option value="block">Close — block or cancel</option></select></label>
}

export function BrowserObjectsView({ kind, objects, policies, onSave, onDelete }: {
  kind: BrowserObjectKind; objects: BrowserObjects; policies: ChannelPolicy[]
  onSave: (kind: BrowserObjectKind, input: SaveInput, id?: string) => Promise<void>
  onDelete: (kind: BrowserObjectKind, id: string) => Promise<void>
}) {
  const items: Editable[] = kind === 'internal-assets' ? objects.internal_assets : kind === 'file-profiles' ? objects.file_profiles : objects.data_types
  const [editing, setEditing] = useState<Editable | null>(null)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [entries, setEntries] = useState('')
  const [includeSubdomains, setIncludeSubdomains] = useState(false)
  const [description, setDescription] = useState('')
  const [extensions, setExtensions] = useState('')
  const [unsupported, setUnsupported] = useState<'allow' | 'block'>('allow')
  const [maximumSize, setMaximumSize] = useState(0)
  const [sizeUpload, setSizeUpload] = useState<'allow' | 'block'>('allow')
  const [sizeDownload, setSizeDownload] = useState<'allow' | 'block'>('allow')
  const [errorUpload, setErrorUpload] = useState<'allow' | 'block'>('allow')
  const [errorDownload, setErrorDownload] = useState<'allow' | 'block'>('allow')
  const [category, setCategory] = useState('Custom')
  const [matchCategories, setMatchCategories] = useState('')
  const [comments, setComments] = useState('')
  const [sourceId, setSourceId] = useState('')
  const [sourceName, setSourceName] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const labels = copy[kind]

  const reset = () => {
    setName(''); setEntries(''); setIncludeSubdomains(false); setDescription(''); setExtensions(''); setUnsupported('allow'); setMaximumSize(0); setSizeUpload('allow'); setSizeDownload('allow'); setErrorUpload('allow'); setErrorDownload('allow')
    setCategory('Custom'); setMatchCategories(''); setComments(''); setSourceId(''); setSourceName(''); setError('')
  }
  const openNew = () => { setEditing(null); reset(); setOpen(true) }
  const openEdit = (item: Editable) => {
    reset(); setEditing(item); setName(item.name); setComments(item.comments); setSourceId('match_categories' in item ? item.source_id : ''); setSourceName('match_categories' in item && item.source_id ? `Copy of ${item.source_id}` : '')
    if ('entries' in item) { setEntries(item.entries.join('\n')); setIncludeSubdomains(item.include_subdomains) }
    if ('file_extensions' in item) { setDescription(item.description); setExtensions(item.file_extensions.join('\n')); setUnsupported(item.unsupported_files); setMaximumSize(item.maximum_file_size_mb); setSizeUpload(item.size_exceeded_upload); setSizeDownload(item.size_exceeded_download); setErrorUpload(item.inspection_error_upload); setErrorDownload(item.inspection_error_download) }
    if ('match_categories' in item) { setCategory(item.category); setMatchCategories(item.match_categories.join('\n')); setDescription(item.description) }
    setOpen(true)
  }
  const openDuplicate = (item: Editable) => {
    reset(); setEditing(null); setName(`${item.name} Copy`); setComments(item.comments); setSourceId(item.id); setSourceName(item.name)
    if ('match_categories' in item) { setCategory(item.category); setMatchCategories(item.match_categories.join('\n')); setDescription(item.description) }
    setOpen(true)
  }
  const save = async (event: React.FormEvent) => {
    event.preventDefault(); setPending(true); setError('')
    const input: BrowserObjectInput = { name: name.trim(), comments: comments.trim(), source_id: sourceId }
    if (kind === 'internal-assets') { input.entries = entries.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean); input.include_subdomains = includeSubdomains }
    if (kind === 'file-profiles') { input.description = description.trim(); input.file_extensions = extensions.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean); input.unsupported_files = unsupported; input.maximum_file_size_mb = maximumSize; input.size_exceeded_upload = sizeUpload; input.size_exceeded_download = sizeDownload; input.inspection_error_upload = errorUpload; input.inspection_error_download = errorDownload }
    if (kind === 'data-types') { input.category = category.trim(); input.match_categories = matchCategories.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean); input.description = description.trim() }
    try { await onSave(kind, input, editing?.id); setOpen(false) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Object save failed') } finally { setPending(false) }
  }
  const remove = async (item: Editable) => {
    if (!window.confirm(`Delete “${item.name}”?`)) return
    setPending(true); setError('')
    try { await onDelete(kind, item.id) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Object deletion failed') } finally { setPending(false) }
  }
  const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 focus:border-teal-300/60 focus:outline-none'

  return <section className="space-y-4" aria-label={labels.title}>
    <div className="flex flex-wrap items-center justify-between gap-3"><p className="max-w-3xl text-xs leading-5 text-slate-500">{labels.description}</p><button type="button" onClick={openNew} className="flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023]"><Plus size={16}/>{labels.add}</button></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {kind === 'data-types' ? <DataTypeCatalogBrowser items={objects.data_types} policies={policies} pending={pending} onDuplicate={(item) => openDuplicate(item)} onEdit={(item) => openEdit(item)} onDelete={(item) => void remove(item)}/> : <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[850px] text-left text-sm"><thead><tr className="bg-[#0b1721] text-[11px] uppercase tracking-wider text-slate-500"><th className="px-4 py-3 font-medium">Name</th><th className="px-3 py-3 font-medium">{kind === 'internal-assets' ? 'Entries' : 'File handling'}</th><th className="px-3 py-3 font-medium">Used in Policies</th><th className="px-3 py-3 font-medium">Last modified</th><th className="px-4 py-3 text-right font-medium">Actions</th></tr></thead><tbody>{items.map((item) => {
      const used = usedIn(kind, item.id, policies)
      const immutable = 'custom' in item && !item.custom
      return <tr key={item.id} className="border-t border-slate-800/70"><td className="px-4 py-3"><div className="font-medium text-slate-200">{item.name}</div><div className="mt-1 text-xs text-slate-500">{'source_id' in item && item.source_id ? `Copy of ${item.source_id}` : 'description' in item && item.description ? item.description : item.comments || (immutable ? 'Built-in detector group' : 'Custom object')}</div></td><td className="max-w-md px-3 py-3 text-xs text-slate-400">{'entries' in item ? <><div>{item.entries.join(', ') || 'No entries'}</div><div className="mt-1 text-slate-500">{item.entries.length} entries · subdomains {item.include_subdomains ? 'included' : 'excluded'}</div></> : 'file_extensions' in item ? <><div>{item.file_extensions.join(', ') || 'No specific extensions'}</div><div className="mt-1 text-slate-500">Unsupported: {item.unsupported_files} · Size: {item.maximum_file_size_mb ? `${item.maximum_file_size_mb} MB` : 'unlimited'}</div><div className="mt-1 text-slate-500">Size exceeded ↑ {item.size_exceeded_upload} / ↓ {item.size_exceeded_download}; inspection error ↑ {item.inspection_error_upload} / ↓ {item.inspection_error_download}</div></> : <><div>{item.match_categories.join(', ')}</div><div className="mt-1 text-slate-500">{item.detection}</div></>}</td><td className="max-w-56 px-3 py-3 text-xs text-slate-400">{used.map((policy) => policy.name).join(', ') || 'Not used'}</td><td className="px-3 py-3 text-xs text-slate-500">{item.updated_at ? new Date(item.updated_at).toLocaleString() : 'Built in'}</td><td className="px-4 py-3 text-right"><div className="flex justify-end gap-2"><button type="button" aria-label={`Edit ${item.name}`} disabled={immutable} onClick={() => openEdit(item)} className="inline-grid size-9 place-items-center rounded-lg border border-slate-700 text-slate-300 disabled:opacity-30"><Pencil size={15}/></button><button type="button" aria-label={`Delete ${item.name}`} disabled={immutable || used.length > 0 || pending} title={used.length ? 'Remove policy references before deletion.' : ''} onClick={() => void remove(item)} className="inline-grid size-9 place-items-center rounded-lg border border-red-300/25 text-red-200 disabled:opacity-30"><Trash2 size={15}/></button></div></td></tr>
    })}</tbody></table>{!items.length && <div className="p-10 text-center text-sm text-slate-500">No objects created yet.</div>}</div>}

    {open && <Drawer title={editing ? `Edit ${editing.name}` : sourceId ? `Duplicate ${sourceName}` : labels.add} onClose={() => !pending && setOpen(false)}><form onSubmit={(event) => void save(event)} className="space-y-5">
      {sourceId && <p className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-xs leading-5 text-teal-200">Creates a new editable custom data type. The shared built-in object remains unchanged.</p>}
      <label className="block text-xs font-medium text-slate-400">Name<input required maxLength={128} autoFocus value={name} onChange={(event) => setName(event.target.value)} className={inputClass}/></label>
      {kind === 'internal-assets' && <><label className="block text-xs font-medium text-slate-400">Domains, URLs & IP Addresses<textarea value={entries} onChange={(event) => setEntries(event.target.value)} placeholder={'internal.example.com\nhttps://apps.example.com/research\n10.128.1.93'} className={`${inputClass} min-h-36 py-3 font-mono text-xs`}/></label><label className="flex items-center gap-3 text-sm text-slate-300"><input type="checkbox" checked={includeSubdomains} onChange={(event) => setIncludeSubdomains(event.target.checked)} className="size-4 accent-teal-300"/>Include all subdomains</label></>}
      {kind === 'file-profiles' && <>
        <label className="block text-xs font-medium text-slate-400">Description<input maxLength={500} value={description} onChange={(event) => setDescription(event.target.value)} className={inputClass}/></label>
        <label className="block text-xs font-medium text-slate-400">Restricted file extensions<textarea value={extensions} onChange={(event) => setExtensions(event.target.value)} placeholder={'.exe, .msi, .scr\n.pdf, .docx'} className={`${inputClass} min-h-28 py-3 font-mono text-xs`}/></label>
        <label className="block text-xs font-medium text-slate-400">Unsupported Files<select value={unsupported} onChange={(event) => setUnsupported(event.target.value as 'allow' | 'block')} className={inputClass}><option value="allow">Allow</option><option value="block">Block</option></select></label>
        <label className="block text-xs font-medium text-slate-400">Maximum file size (MB)<input type="number" min={0} max={1048576} step={1} value={maximumSize} onChange={(event) => setMaximumSize(Number(event.target.value))} className={inputClass}/><span className="mt-2 block text-xs text-slate-500">0 disables the size limit. The limit is signed into each file scope that uses this profile.</span></label>
        <div className="grid gap-4 sm:grid-cols-2">
          <FailureChoice label="Upload when size is exceeded" value={sizeUpload} onChange={setSizeUpload}/>
          <FailureChoice label="Download when size is exceeded" value={sizeDownload} onChange={setSizeDownload}/>
          <FailureChoice label="Upload when inspection is incomplete" value={errorUpload} onChange={setErrorUpload}/>
          <FailureChoice label="Download when inspection is incomplete" value={errorDownload} onChange={setErrorDownload}/>
        </div>
        <p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs leading-5 text-amber-200">Open allows the file when the size limit or inspection boundary is exceeded. Close blocks or cancels it. An unconditional Block rule remains blocked regardless of these failure settings.</p>
      </>}
      {kind === 'data-types' && <><label className="block text-xs font-medium text-slate-400">Description<textarea maxLength={1000} value={description} onChange={(event) => setDescription(event.target.value)} placeholder="Describe what this data type detects and how it should be used." className={`${inputClass} min-h-24 py-3`}/></label><label className="block text-xs font-medium text-slate-400">Category<input required maxLength={128} value={category} onChange={(event) => setCategory(event.target.value)} className={inputClass}/></label><label className="block text-xs font-medium text-slate-400">Existing detector categories<textarea required value={matchCategories} onChange={(event) => setMatchCategories(event.target.value)} placeholder={'pii\ncustomer_data\nCREDIT_CARD'} className={`${inputClass} min-h-28 py-3 font-mono text-xs`}/></label></>}
      <label className="block text-xs font-medium text-slate-400">Comments<input maxLength={500} value={comments} onChange={(event) => setComments(event.target.value)} className={inputClass}/></label>
      <p className="rounded-lg border border-teal-300/15 bg-teal-300/[0.04] p-3 text-xs leading-5 text-slate-400">References are resolved when Management signs policy manifests. Editing an object updates future signed rollouts without duplicating endpoint matching logic.</p>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      <div className="flex justify-end gap-3 border-t border-slate-800 pt-5"><button type="button" disabled={pending} onClick={() => setOpen(false)} className="min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300">Cancel</button><button type="submit" disabled={pending || !name.trim()} className="min-h-11 rounded-lg bg-teal-300 px-5 text-sm font-semibold text-[#082023] disabled:opacity-50">{pending ? 'Saving…' : 'Save'}</button></div>
    </form></Drawer>}
  </section>
}
