import { useState } from 'react'
import { ArrowDown, ArrowUp, Copy, Pencil, Plus, Search, Trash2 } from 'lucide-react'
import type { api } from './api'
import { defaultDraft, draftFor, eventOptionFor, eventOptions, listText, policyInput, selectedEventOptions, withEventTypes } from './browserPolicyDraft'
import type { Capability, Draft } from './browserPolicyDraft'
import { Drawer } from './components/UI'
import { DataTypeMultiSelect } from './DataTypeCatalog'
import { UrlCategorySelect } from './UrlCategorySelect'
import type { BrowserObjects, ChannelPolicy, IdentityAccess } from './types'

type CreateInput = Parameters<typeof api.createChannelPolicy>[0]
type UpdateInput = Parameters<typeof api.updateChannelPolicy>[1]

const builtIn = new Set(['browser-uploads', 'browser-prompts', 'browser-downloads', 'web-access', 'password-reuse', 'phishing-protection'])
const actionLabels = { audit: 'Detect', warn: 'Ask', block: 'Block', prevent: 'Prevent on detection', off: 'Allow / bypass' }
const focusRing = 'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300'

function RuleSection({ title, detail, children }: { title: string; detail: string; children: React.ReactNode }) {
  return <section className="space-y-4 border-t border-slate-800 pt-6 first:border-t-0 first:pt-0">
    <div><h3 className="text-sm font-semibold text-slate-200">{title}</h3><p className="mt-1 text-xs leading-5 text-slate-500">{detail}</p></div>
    {children}
  </section>
}

function ChoiceCard({ name, value, checked, label, description, onChange, multiple = false }: {
  name: string; value: string; checked: boolean; label: string; description: string; onChange: (value: string) => void; multiple?: boolean
}) {
  return <label className={`flex min-h-20 cursor-pointer items-start gap-3 rounded-lg border px-3 py-3 text-sm transition ${checked ? 'border-teal-300/50 bg-teal-300/[0.07] text-slate-100' : 'border-slate-800 bg-[#0b1721] text-slate-300 hover:border-slate-600'} ${focusRing}`}>
    <input type={multiple ? 'checkbox' : 'radio'} name={name} value={value} checked={checked} onChange={() => onChange(value)} className={`mt-1 size-4 shrink-0 accent-teal-300 ${focusRing}`}/>
    <span><span className="block font-medium">{label}</span><span className="mt-1 block text-xs leading-5 text-slate-500">{description}</span></span>
  </label>
}

function ManagedApplicationSelect({ identity, selectedIds, onChange }: { identity: IdentityAccess; selectedIds: string[]; onChange: (ids: string[]) => void }) {
  const [query, setQuery] = useState('')
  const needle = query.trim().toLowerCase()
  const applications = identity.managed_applications.filter((application) => !needle || `${application.name} ${application.type} ${application.main_url}`.toLowerCase().includes(needle))
  return <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0b1721]">
    <div className="flex flex-wrap items-center gap-3 border-b border-slate-800 p-3">
      <label className="relative min-w-52 flex-1"><span className="sr-only">Search managed applications</span><Search size={15} className="pointer-events-none absolute left-3 top-3.5 text-slate-500"/><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search managed applications" className={`min-h-11 w-full rounded-lg border border-slate-700 bg-[#0a151e] pl-9 pr-3 text-sm text-slate-200 ${focusRing}`}/></label>
      <span className="text-xs text-slate-400">{selectedIds.length} selected</span>
      <button type="button" disabled={!selectedIds.length} onClick={() => onChange([])} className={`min-h-9 rounded-md border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40 ${focusRing}`}>Clear</button>
    </div>
    <div className="max-h-64 space-y-1 overflow-y-auto p-2">
      {applications.map((application) => <label key={application.id} className={`flex min-h-14 cursor-pointer items-start gap-3 rounded-md px-3 py-2.5 ${focusRing} ${selectedIds.includes(application.id) ? 'bg-teal-300/[0.07]' : 'hover:bg-slate-800/50'}`}>
        <input type="checkbox" aria-label={`Select ${application.name}`} checked={selectedIds.includes(application.id)} onChange={(event) => onChange(event.target.checked ? [...selectedIds, application.id] : selectedIds.filter((id) => id !== application.id))} className={`mt-1 size-4 shrink-0 accent-teal-300 ${focusRing}`}/>
        <span className="min-w-0"><span className="block text-sm font-medium text-slate-200">{application.name}</span><span className="mt-1 block break-all text-xs leading-5 text-slate-500">{application.type === 'configured' ? application.application_kind === 'genai' ? 'Managed GenAI' : 'Managed web application' : 'Custom application'} · {application.main_url}</span></span>
      </label>)}
      {!applications.length && <p className="p-6 text-center text-xs text-slate-500">No managed applications match this search.</p>}
    </div>
    <p className="border-t border-slate-800 px-3 py-2 text-[11px] leading-4 text-slate-500">Selections come from Settings → Managed applications. Saving expands their hostnames and URLs into the signed destination scope.</p>
  </div>
}

function AssetChoices({ legend, assets, selected, onChange }: { legend: string; assets: BrowserObjects['internal_assets']; selected: string[]; onChange: (ids: string[]) => void }) {
  return <fieldset><legend className="text-xs font-medium text-slate-400">{legend}</legend><div className="mt-2 max-h-40 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{assets.map((asset) => <label key={asset.id} className="flex min-h-8 cursor-pointer items-center gap-2 text-sm text-slate-300"><input type="checkbox" className={`size-4 accent-teal-300 ${focusRing}`} checked={selected.includes(asset.id)} onChange={(event) => onChange(event.target.checked ? [...selected, asset.id] : selected.filter((id) => id !== asset.id))}/>{asset.name}</label>)}{!assets.length && <p className="text-xs text-slate-500">Create reusable assets under Internal Assets first.</p>}</div></fieldset>
}

function destinationLabel(policy: ChannelPolicy, objects: BrowserObjects, identity: IdentityAccess) {
  const assets = objects.internal_assets.filter((asset) => policy.internal_asset_ids.includes(asset.id)).map((asset) => asset.name)
  const applications = identity.managed_applications.filter((application) => policy.managed_application_ids.includes(application.id)).map((application) => application.name)
  return [...assets, ...applications, ...policy.providers, ...policy.destinations, ...policy.risk_categories.map((category) => `category:${category}`)].join(', ') || 'Any destination'
}

export function BrowserPolicyRules({ capability, policies, objects, identity, onCreate, onUpdate, onClone, onMove, onDelete }: {
  capability: Capability; policies: ChannelPolicy[]; objects: BrowserObjects; identity: IdentityAccess
  onCreate: (input: CreateInput) => Promise<void>; onUpdate: (id: string, patch: UpdateInput) => Promise<void>
  onClone: (id: string, position: 'above' | 'below') => Promise<void>; onMove: (id: string, direction: 'up' | 'down', targetID?: string) => Promise<void>
  onDelete: (id: string) => Promise<void>
}) {
  const [selected, setSelected] = useState('')
  const [query, setQuery] = useState('')
  const [editing, setEditing] = useState<ChannelPolicy | null>(null)
  const [open, setOpen] = useState(false)
  const [draft, setDraft] = useState<Draft>(() => defaultDraft(capability))
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const channels = new Set(eventOptions[capability].map((option) => option.channel))
  const capabilityRules = policies.filter((policy) => channels.has(policy.channel))
  const rules = capabilityRules.filter((policy) => !query.trim() || `${policy.name} ${(policy.event_types || [policy.event_type]).join(' ')} ${policy.comments}`.toLowerCase().includes(query.trim().toLowerCase()))
  const current = policies.find((policy) => policy.id === selected)
  const currentIndex = capabilityRules.findIndex((policy) => policy.id === selected)
  const previousRule = currentIndex > 0 ? capabilityRules[currentIndex - 1] : undefined
  const nextRule = currentIndex >= 0 && currentIndex < capabilityRules.length - 1 ? capabilityRules[currentIndex + 1] : undefined
  const option = eventOptionFor(capability, draft)
  const selectedOptions = selectedEventOptions(capability, draft)

  const openNew = () => { setEditing(null); setDraft(defaultDraft(capability)); setError(''); setOpen(true) }
  const openEdit = (policy: ChannelPolicy) => { setEditing(policy); setDraft(draftFor(policy, identity)); setSelected(policy.id); setError(''); setOpen(true) }
  const run = async (operation: () => Promise<void>) => {
    setPending(true); setError('')
    try { await operation() } catch (cause) { setError(cause instanceof Error ? cause.message : 'Browser policy operation failed') } finally { setPending(false) }
  }
  const save = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!selectedOptions.length) {
      setError('Select at least one Event Type before saving.')
      return
    }
    if (draft.destination_mode === 'managed' && !draft.managed_application_ids.length) {
      setError('Select at least one managed application, or choose another destination scope.')
      return
    }
    const input = policyInput(draft, capability, identity, objects)
    await run(async () => {
      if (editing) await onUpdate(editing.id, input)
      else await onCreate({ ...input, policy_url: '' })
      setOpen(false)
    })
  }
  const inputClass = `mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 focus:border-teal-300/60 focus:outline-none ${focusRing}`
  const title = capability === 'dlp' ? 'Data Loss Prevention' : capability === 'access' ? 'Access Control' : 'Secure Browsing'
  const showFileProfile = capability === 'dlp' && selectedOptions.some((item) => ['file_upload', 'file_download'].includes(item.event_type)) || capability === 'access' && Boolean(draft.access_upload_action || draft.access_download_action)
  const selectedFileProfile = objects.file_profiles.find((profile) => profile.id === draft.file_profile_id)
  const eventSelectionMissing = !selectedOptions.length
  const managedSelectionMissing = (draft.destination_mode === 'managed' && !draft.managed_application_ids.length) || (draft.destination_mode === 'genai' && !identity.managed_applications.some((application) => application.type === 'configured'))

  return <section className="space-y-4" aria-label={`${title} rules`}>
    <div className="flex flex-wrap items-center gap-2">
      <button type="button" onClick={openNew} className="flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023]"><Plus size={16}/>Create new</button>
      <button type="button" disabled={!current || pending} onClick={() => current && void run(() => onClone(current.id, 'above'))} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40">Clone above</button>
      <button type="button" disabled={!current || pending} onClick={() => current && void run(() => onClone(current.id, 'below'))} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40">Clone below</button>
      <button type="button" aria-label="Move rule up" disabled={!current || !previousRule || pending} onClick={() => current && previousRule && void run(() => onMove(current.id, 'up', previousRule.id))} className="grid size-10 place-items-center rounded-lg border border-slate-700 text-slate-300 disabled:opacity-40"><ArrowUp size={16}/></button>
      <button type="button" aria-label="Move rule down" disabled={!current || !nextRule || pending} onClick={() => current && nextRule && void run(() => onMove(current.id, 'down', nextRule.id))} className="grid size-10 place-items-center rounded-lg border border-slate-700 text-slate-300 disabled:opacity-40"><ArrowDown size={16}/></button>
      <button type="button" disabled={!current || builtIn.has(current.id) || pending} title={current && builtIn.has(current.id) ? 'Built-in rules can be edited or cloned, but not deleted.' : ''} onClick={() => current && window.confirm(`Delete rule “${current.name}”?`) && void run(() => onDelete(current.id))} className="flex min-h-10 items-center gap-2 rounded-lg border border-red-300/25 px-3 text-xs text-red-200 disabled:opacity-40"><Trash2 size={15}/>Delete</button>
      <label className="relative ml-auto min-w-56 flex-1 sm:max-w-xs"><Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"/><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search rules" aria-label={`Search ${title} rules`} className="min-h-10 w-full rounded-lg border border-slate-700 bg-[#0b1721] pl-9 pr-3 text-sm text-slate-200"/></label>
    </div>
    {error && !open && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[1100px] text-left text-sm"><thead><tr className="bg-[#0b1721] text-[11px] uppercase tracking-wider text-slate-500">{['#', 'Name', 'Event type', 'Source', 'Destination', 'Data Types', 'Action', 'Logging', ''].map((label) => <th key={label} className="px-3 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{rules.map((policy, rowIndex) => {
      const dataTypes = [...objects.data_types.filter((item) => policy.data_type_ids.includes(item.id)).map((item) => item.name), ...policy.entity_categories]
      return <tr key={policy.id} onClick={() => setSelected(policy.id)} className={`cursor-pointer border-t border-slate-800/70 ${selected === policy.id ? 'bg-teal-300/[0.06]' : 'hover:bg-slate-800/30'}`}><td className="px-3 py-3 text-xs text-slate-500" title={`Console rule order ${policy.priority}; its signed scopes remain contiguous`}>{rowIndex + 1}</td><td className="px-3 py-3"><div className="font-medium text-slate-200">{policy.name}</div><div className="mt-1 text-xs text-slate-500">{policy.enabled ? 'Active' : 'Inactive'} · {policy.rule_type}</div></td><td className="px-3 py-3 text-xs text-slate-400">{(policy.event_types || [policy.event_type]).map((eventType) => eventOptions[capability].find((item) => item.event_type === eventType)?.label || eventType.replaceAll('_', ' ')).join(' + ')}</td><td className="px-3 py-3 text-xs text-slate-400">{policy.endpoint_users.length || policy.endpoint_groups.length || policy.endpoint_group_ids.length ? `${policy.endpoint_users.length + policy.endpoint_groups.length + policy.endpoint_group_ids.length} selected` : 'Entire organization'}</td><td className="max-w-64 px-3 py-3 text-xs text-slate-400"><div className="truncate" title={destinationLabel(policy, objects, identity)}>{destinationLabel(policy, objects, identity)}</div></td><td className="max-w-48 px-3 py-3 text-xs text-slate-400"><div>{dataTypes.join(', ') || (capability === 'dlp' ? 'Any detector finding' : '—')}</div>{policy.minimum_match_count > 1 && <div className="mt-1 text-[11px] text-amber-300">≥ {policy.minimum_match_count} matches required</div>}</td><td className="px-3 py-3 text-xs text-slate-300">{policy.enabled ? actionLabels[policy.action] : 'Off'}</td><td className={`px-3 py-3 text-xs ${policy.logging_enabled !== false ? 'text-teal-200' : 'text-slate-500'}`}>{policy.logging_enabled !== false ? 'Enabled' : 'Disabled'}</td><td className="px-3 py-3 text-right"><button type="button" aria-label={`Edit ${policy.name}`} onClick={(event) => { event.stopPropagation(); openEdit(policy) }} className="inline-grid size-9 place-items-center rounded-lg border border-slate-700 text-slate-300"><Pencil size={15}/></button></td></tr>
    })}</tbody></table>{!rules.length && <div className="p-10 text-center text-sm text-slate-500">No rules match this search.</div>}</div>
    <p className="text-xs leading-5 text-slate-500">Ordered first-match rules. Empty scope fields match all values. Logging controls privacy-safe evidence for the matched rule; disabling it never disables enforcement.</p>

    {open && <Drawer wide title={editing ? `Edit rule — ${editing.name}` : `New ${title} rule`} onClose={() => !pending && setOpen(false)}><form onSubmit={(event) => void save(event)} className="space-y-6">
      <RuleSection title="Rule definition" detail="Name the control and choose one or more activities it evaluates.">
        <label className="flex min-h-11 cursor-pointer items-center gap-3 text-sm text-slate-300"><input type="checkbox" checked={draft.enabled} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} className={`size-4 accent-teal-300 ${focusRing}`}/>Active</label>
        <label className="block text-xs font-medium text-slate-400">Rule name<input required maxLength={128} autoFocus value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="Example: Confirm bulk HKID submission" className={inputClass}/></label>
        {capability === 'dlp' && <fieldset><legend className="text-xs font-medium text-slate-400">Rule Type</legend><div className="mt-2 grid gap-3 sm:grid-cols-2">{[['genai', 'GenAI', 'Prompts, paste, and AI file uploads'], ['browse', 'Browse', 'General browsing and file downloads']].map(([value, label, description]) => <ChoiceCard key={value} name="rule-type" value={value} checked={draft.rule_type === value} label={label} description={description} onChange={(ruleType) => setDraft({ ...draft, rule_type: ruleType as ChannelPolicy['rule_type'] })}/>)}</div></fieldset>}
        <fieldset><legend className="text-xs font-medium text-slate-400">Event Type</legend>{capability === 'dlp' && <div className="mt-1 flex flex-wrap items-center gap-2"><span className="mr-auto text-xs text-slate-500">{selectedOptions.length} selected</span><button type="button" aria-label="Select all Event Types" disabled={selectedOptions.length === eventOptions[capability].length} onClick={() => setDraft(withEventTypes(draft, capability, eventOptions[capability].map((item) => item.event_type)))} className={`min-h-9 rounded-md border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40 ${focusRing}`}>Select all</button><button type="button" aria-label="Clear Event Types" disabled={!selectedOptions.length} onClick={() => setDraft(withEventTypes(draft, capability, []))} className={`min-h-9 rounded-md border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40 ${focusRing}`}>Clear</button></div>}<div className={`mt-2 grid gap-3 ${eventOptions[capability].length > 1 ? 'sm:grid-cols-2' : ''}`}>{eventOptions[capability].map((item) => <ChoiceCard key={item.event_type} name="event-type" value={item.event_type} multiple={capability === 'dlp'} checked={capability === 'dlp' ? draft.event_types.includes(item.event_type) : option.event_type === item.event_type} label={item.label} description={item.description} onChange={(eventType) => { if (capability === 'dlp') { const next = draft.event_types.includes(eventType) ? draft.event_types.filter((value) => value !== eventType) : [...draft.event_types, eventType]; setDraft(withEventTypes(draft, capability, next)) } else { setDraft(withEventTypes(draft, capability, [eventType])) } }}/>)}</div>{capability === 'dlp' ? <><p role="status" className={`mt-3 rounded-lg border p-3 text-xs leading-5 ${eventSelectionMissing ? 'border-amber-300/20 bg-amber-300/[0.04] text-amber-200' : 'border-teal-300/20 bg-teal-300/[0.04] text-slate-300'}`}>{selectedOptions.length ? <><span className="font-medium text-teal-200">{selectedOptions.length} event type{selectedOptions.length === 1 ? '' : 's'} selected:</span> {selectedOptions.map((item) => item.label).join(', ')}. Management will generate {selectedOptions.length} exact signed scope{selectedOptions.length === 1 ? '' : 's'}.</> : 'No Event Types selected. Select at least one option before saving.'}</p><p className="mt-2 text-xs leading-5 text-slate-500">Each selection keeps its own channel and activity. File Profiles apply only to File Upload and File Download scopes; Prompt and Paste scopes are generated without file filters. Editing the selection never changes the console rule’s priority.</p></> : <p className="mt-2 text-xs leading-5 text-slate-500">Event Type remains editable so a rule can be corrected without cloning it. Ordered rule priority is unchanged.</p>}</fieldset>
      </RuleSection>

      <RuleSection title="Source and destination" detail="Scope the rule by organization members and centrally managed application objects.">
        <div className="grid gap-4 sm:grid-cols-2"><label className="text-xs font-medium text-slate-400">Source<select value={draft.source} onChange={(event) => setDraft({ ...draft, source: event.target.value as Draft['source'] })} className={inputClass}><option value="all">Entire organization</option><option value="selected">Selected users and groups</option></select></label><label className="text-xs font-medium text-slate-400">Destination<select aria-label="Destination" value={draft.destination_mode} onChange={(event) => setDraft({ ...draft, destination_mode: event.target.value as Draft['destination_mode'] })} className={inputClass}><option value="any">Any destination</option>{['dlp', 'access'].includes(capability) && <option value="genai">Any GenAI platform</option>}<option value="managed">Managed applications</option><option value="specific">Specific destinations and internal assets</option></select></label></div>
        {draft.source === 'selected' && <div className="grid gap-4 sm:grid-cols-2"><label className="text-xs font-medium text-slate-400">Endpoint users<textarea value={draft.endpoint_users} onChange={(event) => setDraft({ ...draft, endpoint_users: event.target.value })} className={`${inputClass} min-h-20 py-3`}/></label><label className="text-xs font-medium text-slate-400">Endpoint groups<textarea value={draft.endpoint_groups} onChange={(event) => setDraft({ ...draft, endpoint_groups: event.target.value })} className={`${inputClass} min-h-20 py-3`}/></label></div>}
        {draft.source === 'selected' && <fieldset><legend className="text-xs font-medium text-slate-400">Directory groups</legend><div className="mt-2 max-h-40 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{identity.groups.map((group) => <label key={group.id} className="flex min-h-8 cursor-pointer items-center gap-2 text-sm text-slate-300"><input type="checkbox" className={`size-4 accent-teal-300 ${focusRing}`} checked={draft.endpoint_group_ids.includes(group.id)} onChange={(event) => setDraft({ ...draft, endpoint_group_ids: event.target.checked ? [...draft.endpoint_group_ids, group.id] : draft.endpoint_group_ids.filter((id) => id !== group.id) })}/>{group.name}</label>)}{!identity.groups.length && <p className="text-xs text-slate-500">Create directory groups under Settings → Users, Groups and Applications first.</p>}</div></fieldset>}
        {draft.destination_mode === 'genai' && <p className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-xs leading-5 text-teal-200">Applies to all {identity.managed_applications.filter((application) => application.type === 'configured' && (application.application_kind || 'genai') === 'genai').length} configured GenAI applications. Custom applications are included only when selected explicitly.</p>}
        {draft.destination_mode === 'managed' && <><ManagedApplicationSelect identity={identity} selectedIds={draft.managed_application_ids} onChange={(managed_application_ids) => setDraft({ ...draft, managed_application_ids })}/>{managedSelectionMissing && <p role="alert" className="text-xs text-amber-200">Select at least one managed application before saving.</p>}{draft.legacy_providers.length > 0 && <p className="text-xs leading-5 text-slate-500">Legacy provider filters ({draft.legacy_providers.join(', ')}) will be replaced by the selected managed-application scope when saved.</p>}</>}
        {draft.destination_mode === 'specific' && <div className="space-y-4"><label className="block text-xs font-medium text-slate-400">URLs, domains, categories, or destination patterns<textarea value={draft.destinations} onChange={(event) => setDraft({ ...draft, destinations: event.target.value })} className={`${inputClass} min-h-24 py-3`}/></label><fieldset><legend className="text-xs font-medium text-slate-400">Internal assets</legend><div className="mt-2 max-h-40 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{objects.internal_assets.map((asset) => <label key={asset.id} className="flex min-h-8 cursor-pointer items-center gap-2 text-sm text-slate-300"><input type="checkbox" className={`size-4 accent-teal-300 ${focusRing}`} checked={draft.internal_asset_ids.includes(asset.id)} onChange={(event) => setDraft({ ...draft, internal_asset_ids: event.target.checked ? [...draft.internal_asset_ids, asset.id] : draft.internal_asset_ids.filter((id) => id !== asset.id) })}/>{asset.name}</label>)}{!objects.internal_assets.length && <p className="text-xs text-slate-500">Create reusable destinations under Internal Assets first.</p>}</div></fieldset></div>}
      </RuleSection>

      {capability === 'access' && <RuleSection title="File protection" detail="Control uploads and downloads independently from the navigation action. Allow and Block do not require content inspection; Detect records privacy-safe evidence.">
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="text-xs font-medium text-slate-400">Upload<select value={draft.access_upload_action} onChange={(event) => setDraft({ ...draft, access_upload_action: event.target.value as Draft['access_upload_action'] })} className={inputClass}><option value="">Not configured</option><option value="allow">Allow</option><option value="audit">Detect</option><option value="block">Block</option></select></label>
          <label className="text-xs font-medium text-slate-400">Download<select value={draft.access_download_action} onChange={(event) => setDraft({ ...draft, access_download_action: event.target.value as Draft['access_download_action'] })} className={inputClass}><option value="">Not configured</option><option value="allow">Allow</option><option value="audit">Detect</option><option value="block">Block</option></select></label>
        </div>
        <p className="rounded-lg border border-slate-800 bg-[#0b1721] p-3 text-xs leading-5 text-slate-500">Local uploads are held before provider replay. Local downloads are paused for a metadata decision, then resumed or cancelled; this path does not claim pre-delivery content inspection. Emulation and Extract require a separately verified backend and are not offered.</p>
      </RuleSection>}

      {capability === 'browsing' && <RuleSection title="Secure Browsing controls" detail="Protected domains enroll the local password verifier. Exclusions bypass this rule. Web-protection settings apply globally to supported browsers on the endpoint.">
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block text-xs font-medium text-slate-400">Protected domains<textarea value={draft.protected_destinations} onChange={(event) => setDraft({ ...draft, protected_destinations: event.target.value })} placeholder={'login.corp.example\nhttps://sso.corp.example/login'} className={`${inputClass} min-h-24 py-3`}/><span className="mt-2 block text-xs leading-5 text-slate-500">Passwords entered here enroll or update the salted local verifier. Password content is never exported.</span></label>
          <label className="block text-xs font-medium text-slate-400">Exclusions<textarea value={draft.exclusions} onChange={(event) => setDraft({ ...draft, exclusions: event.target.value })} placeholder={'trusted.example\n*.internal.example'} className={`${inputClass} min-h-24 py-3`}/><span className="mt-2 block text-xs leading-5 text-slate-500">These URLs or domains bypass this Secure Browsing rule.</span></label>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <AssetChoices legend="Protected internal assets" assets={objects.internal_assets} selected={draft.protected_asset_ids} onChange={(protected_asset_ids) => setDraft({ ...draft, protected_asset_ids })}/>
          <AssetChoices legend="Excluded internal assets" assets={objects.internal_assets} selected={draft.excluded_asset_ids} onChange={(excluded_asset_ids) => setDraft({ ...draft, excluded_asset_ids })}/>
        </div>
        <div className="grid gap-4 sm:grid-cols-3">
          <label className="flex min-h-11 items-center gap-3 rounded-lg border border-slate-800 px-3 text-sm text-slate-300"><input type="checkbox" checked={draft.safe_search} onChange={(event) => setDraft({ ...draft, safe_search: event.target.checked })} className={`size-4 accent-teal-300 ${focusRing}`}/>Safe Search</label>
          <label className="flex min-h-11 items-center gap-3 rounded-lg border border-slate-800 px-3 text-sm text-slate-300"><input type="checkbox" checked={draft.search_reputation} onChange={(event) => setDraft({ ...draft, search_reputation: event.target.checked })} className={`size-4 accent-teal-300 ${focusRing}`}/>Search Reputation</label>
          <label className="text-xs font-medium text-slate-400">Incognito Mode<select value={draft.incognito_mode} onChange={(event) => setDraft({ ...draft, incognito_mode: event.target.value as Draft['incognito_mode'] })} className={inputClass}><option value="none">None — leave unchanged</option><option value="enable">Enable</option><option value="disable">Disable</option></select></label>
        </div>
        <p className="rounded-lg border border-slate-800 bg-[#0b1721] p-3 text-xs leading-5 text-slate-500">Search Reputation displays only trusted provider verdicts; it does not infer phishing from a domain name. Incognito changes use Chrome and Edge enterprise policy on Windows and may require a browser restart.</p>
      </RuleSection>}

      {capability === 'dlp' && <RuleSection title="Sensitive data detection" detail="Choose predefined or custom data types. Their detector categories are expanded automatically during signing.">
        <DataTypeMultiSelect items={objects.data_types} selectedIds={draft.data_type_ids} onChange={(data_type_ids) => setDraft({ ...draft, data_type_ids })}/>
        <details open={Boolean(draft.entity_categories.trim())} className="rounded-lg border border-slate-800 bg-[#0b1721] p-3"><summary className="min-h-8 cursor-pointer text-xs font-medium text-slate-300">Advanced detector categories <span className="font-normal text-slate-500">(optional)</span></summary><label className="mt-3 block text-xs font-medium text-slate-400">Raw categories not represented by a data type<textarea value={draft.entity_categories} onChange={(event) => setDraft({ ...draft, entity_categories: event.target.value })} placeholder={'customer_data\ninternal_project_codename'} className={`${inputClass} min-h-20 py-3 font-mono text-xs`}/></label><p className="mt-2 text-xs leading-5 text-slate-500">Do not repeat HKID or another category already supplied by a selected data type. Duplicate categories are removed on save.</p></details>
        <label className="block text-xs font-medium text-slate-400">Minimum matched findings<input type="number" required min={1} max={1000} step={1} value={draft.minimum_match_count} onChange={(event) => setDraft({ ...draft, minimum_match_count: Number(event.target.value) || 1 })} className={inputClass}/><span className="mt-2 block text-xs leading-5 text-slate-500">The rule applies only at or above this count. Use 4 to require more than three valid matches in the selected data types.</span></label>
      </RuleSection>}

      {showFileProfile && <RuleSection title="File matching" detail="Use one reusable File Profile for extension and unsupported-file handling; do not configure the same extensions twice.">
        <label className="block text-xs font-medium text-slate-400">File Profile<select aria-label="File Profile" value={draft.file_profile_id} onChange={(event) => setDraft({ ...draft, file_profile_id: event.target.value })} className={inputClass}><option value="">None — all file types{draft.file_extensions.length ? ' (preserve legacy inline extensions)' : ''}</option>{objects.file_profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}</select><span className="mt-2 block text-xs leading-5 text-slate-500">Create and maintain profiles under AI SECURITY → File Profiles.</span></label>
        {selectedFileProfile ? <div className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-xs leading-5 text-slate-300"><div className="font-medium text-teal-200">{selectedFileProfile.name}</div><div className="mt-1">Extensions: {selectedFileProfile.file_extensions.join(', ') || 'All supported types'}</div><div className="mt-1 text-slate-500">Unsupported files: {selectedFileProfile.unsupported_files}. Selecting this profile removes legacy inline extensions on save.</div></div> : draft.file_extensions.length ? <div className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs leading-5 text-amber-200"><div className="font-medium">Legacy inline extensions preserved</div><div className="mt-1 font-mono">{draft.file_extensions.join(', ')}</div><p className="mt-2 text-slate-500">Select a File Profile to replace these values and centralize future changes.</p></div> : <p className="text-xs leading-5 text-slate-500">No file-type restriction. Selected sensitive-data detection still applies.</p>}
      </RuleSection>}

      <RuleSection title="Response and evidence" detail="Choose the user-facing action and retain privacy-safe audit evidence.">
        {capability !== 'dlp' && <UrlCategorySelect selected={listText(draft.risk_categories)} onChange={(values) => setDraft({ ...draft, risk_categories: values.join('\n') })}/>}
        <div className="grid gap-4 sm:grid-cols-2"><label className="text-xs font-medium text-slate-400">Action<select value={draft.action} onChange={(event) => setDraft({ ...draft, action: event.target.value as ChannelPolicy['action'] })} className={inputClass}><option value="off">Allow / bypass</option><option value="audit">Detect</option><option value="warn">Ask</option><option value="block">Block{capability === 'dlp' ? ' — without content inspection' : ''}</option>{capability === 'dlp' && <option value="prevent">Prevent — when data types match</option>}</select></label><label className="text-xs font-medium text-slate-400">Logging<select value={draft.logging_enabled ? 'enabled' : 'disabled'} onChange={(event) => setDraft({ ...draft, logging_enabled: event.target.value === 'enabled' })} className={inputClass}><option value="enabled">Enabled — privacy-safe evidence</option><option value="disabled">Disabled — enforce without event logging</option></select></label></div>
        {draft.action === 'warn' && <><label className="block text-xs font-medium text-slate-400">Warning text<textarea required maxLength={500} value={draft.warning_text} onChange={(event) => setDraft({ ...draft, warning_text: event.target.value })} className={`${inputClass} min-h-20 py-3`}/></label><label className="flex min-h-11 cursor-pointer items-center gap-3 text-sm text-slate-300"><input type="checkbox" checked={draft.override_reason_required} onChange={(event) => setDraft({ ...draft, override_reason_required: event.target.checked })} className={`size-4 accent-teal-300 ${focusRing}`}/>Require justification before continuing</label></>}
        <label className="block text-xs font-medium text-slate-400">Comments<input maxLength={500} value={draft.comments} onChange={(event) => setDraft({ ...draft, comments: event.target.value })} placeholder="Add comment…" className={inputClass}/></label>
        <p className="rounded-lg border border-teal-300/15 bg-teal-300/[0.04] p-3 text-xs leading-5 text-slate-400">Object references expand into signed endpoint scope. Redact remains in Firewall policies. Emulation is not offered until a real file-emulation service is configured and verified.</p>
        {selectedOptions.some((item) => item.event_type === 'paste') && <p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs leading-5 text-amber-200">Paste rules require endpoint agent 0.1.25 or newer and the corresponding Browser Sensor package. Existing prompt-submission rules remain independent.</p>}
      </RuleSection>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      <div className="sticky bottom-0 z-10 -mx-1 flex justify-end gap-3 border-t border-slate-800 bg-[#0a151e] px-1 py-4"><button type="button" disabled={pending} onClick={() => setOpen(false)} className={`min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300 ${focusRing}`}>Cancel</button><button type="submit" disabled={pending || !draft.name.trim() || eventSelectionMissing || managedSelectionMissing} className={`flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-5 text-sm font-semibold text-[#082023] disabled:opacity-50 ${focusRing}`}><Copy size={15}/>{pending ? 'Saving…' : 'Save'}</button></div>
    </form></Drawer>}
  </section>
}
