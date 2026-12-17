import { useState } from 'react'
import { ArrowDown, ArrowUp, Copy, Pencil, Plus, Search, Trash2 } from 'lucide-react'
import type { api } from './api'
import { Drawer } from './components/UI'
import { DataTypeMultiSelect } from './DataTypeCatalog'
import type { BrowserObjects, ChannelPolicy, IdentityAccess } from './types'

type Capability = 'access' | 'browsing' | 'dlp'
type CreateInput = Parameters<typeof api.createChannelPolicy>[0]
type UpdateInput = Parameters<typeof api.updateChannelPolicy>[1]
type EventOption = { channel: string; event_type: string; activity: string; label: string }

const eventOptions: Record<Capability, EventOption[]> = {
  access: [{ channel: 'web_access', event_type: 'access', activity: 'connect', label: 'Access' }],
  browsing: [
    { channel: 'password_reuse', event_type: 'password_reuse', activity: 'submit', label: 'Password Reuse' },
    { channel: 'phishing_protection', event_type: 'phishing_event', activity: 'connect', label: 'Phishing Event' },
  ],
  dlp: [
    { channel: 'browser_prompt', event_type: 'prompt', activity: 'submit', label: 'Prompt' },
    { channel: 'browser_upload', event_type: 'file_upload', activity: 'upload', label: 'File Upload' },
    { channel: 'browser_download', event_type: 'file_download', activity: 'download', label: 'File Download' },
  ],
}

const builtIn = new Set(['browser-uploads', 'browser-prompts', 'browser-downloads', 'web-access', 'password-reuse', 'phishing-protection'])
const actionLabels = { audit: 'Detect', warn: 'Ask', block: 'Prevent / Block', off: 'Allow / bypass' }
const listText = (value: string) => value.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean)
const listValue = (value: string[]) => value.join('\n')

type Draft = {
  name: string; channel: string; rule_type: ChannelPolicy['rule_type']; event_type: string; enabled: boolean; action: ChannelPolicy['action']
  source: 'all' | 'selected'; endpoint_users: string; endpoint_groups: string; endpoint_group_ids: string[]; destination_mode: 'any' | 'genai' | 'selected' | 'specific' | 'managed'
  providers: string; destinations: string; internal_asset_ids: string[]; data_type_ids: string[]; entity_categories: string
  file_extensions: string; file_profile_id: string; risk_categories: string; comments: string; warning_text: string
  managed_application_ids: string[]; minimum_match_count: number; override_reason_required: boolean
}

function defaultDraft(capability: Capability): Draft {
  const option = eventOptions[capability][0]
  return {
    name: '', channel: option.channel, rule_type: capability === 'dlp' ? 'genai' : capability, event_type: option.event_type,
    enabled: true, action: capability === 'dlp' ? 'block' : 'audit', source: 'all', endpoint_users: '', endpoint_groups: '',
    destination_mode: capability === 'dlp' ? 'genai' : 'any', providers: '', destinations: '', internal_asset_ids: [], data_type_ids: [],
    entity_categories: '', file_extensions: '', file_profile_id: '', risk_categories: '', comments: '',
    warning_text: 'Sensitive content may be leaving the approved boundary.', endpoint_group_ids: [], managed_application_ids: [],
    minimum_match_count: 1, override_reason_required: true,
  }
}

function draftFor(policy: ChannelPolicy): Draft {
  return {
    name: policy.name, channel: policy.channel, rule_type: policy.rule_type, event_type: policy.event_type, enabled: policy.enabled,
    action: policy.action, source: policy.endpoint_users.length || policy.endpoint_groups.length || policy.endpoint_group_ids.length ? 'selected' : 'all',
    endpoint_users: listValue(policy.endpoint_users), endpoint_groups: listValue(policy.endpoint_groups),
    destination_mode: policy.managed_application_ids.length ? 'managed' : policy.internal_asset_ids.length || policy.destinations.length ? 'specific' : policy.providers.length ? 'selected' : 'any',
    providers: listValue(policy.providers), destinations: listValue(policy.destinations), internal_asset_ids: policy.internal_asset_ids,
    data_type_ids: policy.data_type_ids, entity_categories: listValue(policy.entity_categories), file_extensions: listValue(policy.file_extensions),
    file_profile_id: policy.file_profile_id, risk_categories: listValue(policy.risk_categories), comments: policy.comments,
    warning_text: policy.warning_text || 'Sensitive content may be leaving the approved boundary.', endpoint_group_ids: policy.endpoint_group_ids, managed_application_ids: policy.managed_application_ids,
    minimum_match_count: policy.minimum_match_count || 1, override_reason_required: policy.override_reason_required,
  }
}

function destinationLabel(policy: ChannelPolicy, objects: BrowserObjects, identity: IdentityAccess) {
  const assets = objects.internal_assets.filter((asset) => policy.internal_asset_ids.includes(asset.id)).map((asset) => asset.name)
  const applications = identity.managed_applications.filter((application) => policy.managed_application_ids.includes(application.id)).map((application) => application.name)
  return [...assets, ...applications, ...policy.providers, ...policy.destinations].join(', ') || 'Any destination'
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
  const rules = capabilityRules.filter((policy) => !query.trim() || `${policy.name} ${policy.event_type} ${policy.comments}`.toLowerCase().includes(query.trim().toLowerCase()))
  const current = policies.find((policy) => policy.id === selected)
  const currentIndex = capabilityRules.findIndex((policy) => policy.id === selected)
  const previousRule = currentIndex > 0 ? capabilityRules[currentIndex - 1] : undefined
  const nextRule = currentIndex >= 0 && currentIndex < capabilityRules.length - 1 ? capabilityRules[currentIndex + 1] : undefined
  const option = eventOptions[capability].find((item) => item.channel === draft.channel) || eventOptions[capability][0]

  const openNew = () => { setEditing(null); setDraft(defaultDraft(capability)); setError(''); setOpen(true) }
  const openEdit = (policy: ChannelPolicy) => { setEditing(policy); setDraft(draftFor(policy)); setSelected(policy.id); setError(''); setOpen(true) }
  const run = async (operation: () => Promise<void>) => {
    setPending(true); setError('')
    try { await operation() } catch (cause) { setError(cause instanceof Error ? cause.message : 'Browser policy operation failed') } finally { setPending(false) }
  }
  const save = async (event: React.FormEvent) => {
    event.preventDefault()
    const providers = draft.destination_mode === 'genai' ? ['gemini', 'microsoft_copilot'] : draft.destination_mode === 'selected' ? listText(draft.providers) : []
    const input = {
      name: draft.name.trim(), channel: option.channel, rule_type: draft.rule_type, event_type: option.event_type,
      enabled: draft.enabled, action: draft.action, activity_actions: [option.activity],
      endpoint_users: draft.source === 'selected' ? listText(draft.endpoint_users) : [], endpoint_groups: draft.source === 'selected' ? listText(draft.endpoint_groups) : [],
      endpoint_group_ids: draft.source === 'selected' ? draft.endpoint_group_ids : [], managed_application_ids: draft.destination_mode === 'managed' ? draft.managed_application_ids : [],
      providers, destinations: draft.destination_mode === 'specific' ? listText(draft.destinations) : [], internal_asset_ids: draft.destination_mode === 'specific' ? draft.internal_asset_ids : [],
      data_type_ids: capability === 'dlp' ? draft.data_type_ids : [], entity_categories: capability === 'dlp' ? listText(draft.entity_categories) : [],
      file_extensions: listText(draft.file_extensions), file_profile_id: draft.file_profile_id, risk_categories: listText(draft.risk_categories),
      comments: draft.comments.trim(), warning_text: draft.warning_text.trim(), override_allowed: true, override_reason_required: draft.override_reason_required,
      minimum_match_count: capability === 'dlp' ? draft.minimum_match_count : 1,
      minimum_agent_version: draft.minimum_match_count > 1 ? '0.1.24' : ['web_access', 'browser_download', 'password_reuse', 'phishing_protection'].includes(option.channel) || draft.file_extensions.trim() || draft.file_profile_id ? '0.1.22' : '0.1.18',
    }
    await run(async () => {
      if (editing) await onUpdate(editing.id, input)
      else await onCreate({ ...input, policy_url: '' })
      setOpen(false)
    })
  }
  const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 focus:border-teal-300/60 focus:outline-none'
  const title = capability === 'dlp' ? 'Data Loss Prevention' : capability === 'access' ? 'Access Control' : 'Secure Browsing'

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
    <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[1100px] text-left text-sm"><thead><tr className="bg-[#0b1721] text-[11px] uppercase tracking-wider text-slate-500">{['#', 'Name', 'Event type', 'Source', 'Destination', 'Data types', 'Action', 'Logging', ''].map((label) => <th key={label} className="px-3 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{rules.map((policy, rowIndex) => {
      const dataTypes = [...objects.data_types.filter((item) => policy.data_type_ids.includes(item.id)).map((item) => item.name), ...policy.entity_categories]
      return <tr key={policy.id} onClick={() => setSelected(policy.id)} className={`cursor-pointer border-t border-slate-800/70 ${selected === policy.id ? 'bg-teal-300/[0.06]' : 'hover:bg-slate-800/30'}`}><td className="px-3 py-3 text-xs text-slate-500" title={`Global signed priority ${policy.priority}`}>{rowIndex + 1}</td><td className="px-3 py-3"><div className="font-medium text-slate-200">{policy.name}</div><div className="mt-1 text-xs text-slate-500">{policy.enabled ? 'Active' : 'Inactive'} · {policy.rule_type}</div></td><td className="px-3 py-3 text-xs text-slate-400">{policy.event_type.replaceAll('_', ' ')}</td><td className="px-3 py-3 text-xs text-slate-400">{policy.endpoint_users.length || policy.endpoint_groups.length || policy.endpoint_group_ids.length ? `${policy.endpoint_users.length + policy.endpoint_groups.length + policy.endpoint_group_ids.length} selected` : 'Entire organization'}</td><td className="max-w-64 px-3 py-3 text-xs text-slate-400"><div className="truncate" title={destinationLabel(policy, objects, identity)}>{destinationLabel(policy, objects, identity)}</div></td><td className="max-w-48 px-3 py-3 text-xs text-slate-400"><div>{dataTypes.join(', ') || (capability === 'dlp' ? 'Any detector finding' : '—')}</div>{policy.minimum_match_count > 1 && <div className="mt-1 text-[11px] text-amber-300">≥ {policy.minimum_match_count} matches required</div>}</td><td className="px-3 py-3 text-xs text-slate-300">{policy.enabled ? actionLabels[policy.action] : 'Off'}</td><td className="px-3 py-3 text-xs text-teal-200" title="This release always retains privacy-safe evidence; per-rule log suppression is not available.">Enabled</td><td className="px-3 py-3 text-right"><button type="button" aria-label={`Edit ${policy.name}`} onClick={(event) => { event.stopPropagation(); openEdit(policy) }} className="inline-grid size-9 place-items-center rounded-lg border border-slate-700 text-slate-300"><Pencil size={15}/></button></td></tr>
    })}</tbody></table>{!rules.length && <div className="p-10 text-center text-sm text-slate-500">No rules match this search.</div>}</div>
    <p className="text-xs leading-5 text-slate-500">Ordered first-match rules. Empty scope fields match all values. Logging remains enabled for privacy-safe evidence; per-rule log suppression is not available in this release.</p>

    {open && <Drawer title={editing ? `Edit rule — ${editing.name}` : `New ${title} rule`} onClose={() => !pending && setOpen(false)}><form onSubmit={(event) => void save(event)} className="space-y-5">
      <label className="flex items-center gap-3 text-sm text-slate-300"><input type="checkbox" checked={draft.enabled} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} className="size-4 accent-teal-300"/>Active</label>
      <label className="block text-xs font-medium text-slate-400">Rule name<input required maxLength={128} autoFocus value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} className={inputClass}/></label>
      {capability === 'dlp' && <label className="block text-xs font-medium text-slate-400">Rule Type<select value={draft.rule_type} onChange={(event) => setDraft({ ...draft, rule_type: event.target.value as ChannelPolicy['rule_type'] })} className={inputClass}><option value="genai">GenAI</option><option value="browse">Browse</option></select></label>}
      <label className="block text-xs font-medium text-slate-400">Event Type<select disabled={Boolean(editing)} value={draft.channel} onChange={(event) => { const next = eventOptions[capability].find((item) => item.channel === event.target.value) || option; setDraft({ ...draft, channel: next.channel, event_type: next.event_type }) }} className={`${inputClass} disabled:opacity-60`}>{eventOptions[capability].map((item) => <option key={item.channel} value={item.channel}>{item.label}</option>)}</select></label>
      <div className="grid gap-4 sm:grid-cols-2"><label className="text-xs font-medium text-slate-400">Source<select value={draft.source} onChange={(event) => setDraft({ ...draft, source: event.target.value as Draft['source'] })} className={inputClass}><option value="all">Entire organization</option><option value="selected">Selected users and groups</option></select></label><label className="text-xs font-medium text-slate-400">Destination<select value={draft.destination_mode} onChange={(event) => setDraft({ ...draft, destination_mode: event.target.value as Draft['destination_mode'] })} className={inputClass}><option value="any">Any destination</option><option value="genai">Any GenAI platform</option><option value="selected">Selected applications / providers</option><option value="specific">Specific destinations and internal assets</option><option value="managed">Managed applications</option></select></label></div>
      {draft.source === 'selected' && <div className="grid gap-4 sm:grid-cols-2"><label className="text-xs font-medium text-slate-400">Endpoint users<textarea value={draft.endpoint_users} onChange={(event) => setDraft({ ...draft, endpoint_users: event.target.value })} className={`${inputClass} min-h-20 py-3`}/></label><label className="text-xs font-medium text-slate-400">Endpoint groups<textarea value={draft.endpoint_groups} onChange={(event) => setDraft({ ...draft, endpoint_groups: event.target.value })} className={`${inputClass} min-h-20 py-3`}/></label></div>}
      {draft.source === 'selected' && <fieldset><legend className="text-xs font-medium text-slate-400">Directory groups</legend><div className="mt-2 max-h-40 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{identity.groups.map((group) => <label key={group.id} className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" className="accent-teal-300" checked={draft.endpoint_group_ids.includes(group.id)} onChange={(event) => setDraft({ ...draft, endpoint_group_ids: event.target.checked ? [...draft.endpoint_group_ids, group.id] : draft.endpoint_group_ids.filter((id) => id !== group.id) })}/>{group.name}</label>)}{!identity.groups.length && <p className="text-xs text-slate-500">Create directory groups under Identity & Access first.</p>}</div></fieldset>}
      {draft.destination_mode === 'managed' && <fieldset><legend className="text-xs font-medium text-slate-400">Managed applications</legend><div className="mt-2 max-h-56 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{identity.managed_applications.map((application) => <label key={application.id} className="flex items-start gap-2 text-sm text-slate-300"><input type="checkbox" className="mt-1 accent-teal-300" checked={draft.managed_application_ids.includes(application.id)} onChange={(event) => setDraft({ ...draft, managed_application_ids: event.target.checked ? [...draft.managed_application_ids, application.id] : draft.managed_application_ids.filter((id) => id !== application.id) })}/><span>{application.name}<span className="block text-xs text-slate-500">{application.type} · {application.main_url}</span></span></label>)}</div></fieldset>}
      {draft.destination_mode === 'selected' && <label className="block text-xs font-medium text-slate-400">Providers / applications<textarea value={draft.providers} onChange={(event) => setDraft({ ...draft, providers: event.target.value })} placeholder={'gemini\nmicrosoft_copilot'} className={`${inputClass} min-h-20 py-3`}/></label>}
      {draft.destination_mode === 'specific' && <div className="space-y-4"><label className="block text-xs font-medium text-slate-400">URLs, domains, categories, or destination patterns<textarea value={draft.destinations} onChange={(event) => setDraft({ ...draft, destinations: event.target.value })} className={`${inputClass} min-h-24 py-3`}/></label><fieldset><legend className="text-xs font-medium text-slate-400">Internal assets</legend><div className="mt-2 max-h-40 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{objects.internal_assets.map((asset) => <label key={asset.id} className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" className="accent-teal-300" checked={draft.internal_asset_ids.includes(asset.id)} onChange={(event) => setDraft({ ...draft, internal_asset_ids: event.target.checked ? [...draft.internal_asset_ids, asset.id] : draft.internal_asset_ids.filter((id) => id !== asset.id) })}/>{asset.name}</label>)}{!objects.internal_assets.length && <p className="text-xs text-slate-500">Create internal assets under Objects first.</p>}</div></fieldset></div>}
      {capability === 'dlp' && <fieldset><legend className="text-xs font-medium text-slate-400">Data Types</legend><div className="mt-2"><DataTypeMultiSelect items={objects.data_types} selectedIds={draft.data_type_ids} onChange={(data_type_ids) => setDraft({ ...draft, data_type_ids })}/></div></fieldset>}
      {capability === 'dlp' && <label className="block text-xs font-medium text-slate-400">Additional detector categories<textarea value={draft.entity_categories} onChange={(event) => setDraft({ ...draft, entity_categories: event.target.value })} placeholder={'pii\nCREDIT_CARD'} className={`${inputClass} min-h-20 py-3`}/></label>}
      {capability === 'dlp' && <label className="block text-xs font-medium text-slate-400">Minimum matched findings<input type="number" required min={1} max={1000} step={1} value={draft.minimum_match_count} onChange={(event) => setDraft({ ...draft, minimum_match_count: Number(event.target.value) || 1 })} className={inputClass}/><span className="mt-2 block text-xs leading-5 text-slate-500">The rule applies only at or above this count. Use 4 to require more than three valid matches in the selected data types.</span></label>}
      {capability !== 'browsing' && <label className="block text-xs font-medium text-slate-400">File extensions<textarea value={draft.file_extensions} onChange={(event) => setDraft({ ...draft, file_extensions: event.target.value })} placeholder={'.pdf, .docx\n.exe, .msi'} className={`${inputClass} min-h-20 py-3`}/></label>}
      {capability !== 'dlp' && <label className="block text-xs font-medium text-slate-400">Risk categories / verdicts<textarea value={draft.risk_categories} onChange={(event) => setDraft({ ...draft, risk_categories: event.target.value })} placeholder={'gambling, unknown\nphishing, malicious'} className={`${inputClass} min-h-20 py-3`}/></label>}
      {capability !== 'browsing' && <label className="block text-xs font-medium text-slate-400">File Profile<select value={draft.file_profile_id} onChange={(event) => setDraft({ ...draft, file_profile_id: event.target.value })} className={inputClass}><option value="">None</option>{objects.file_profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}</select></label>}
      <div className="grid gap-4 sm:grid-cols-2"><label className="text-xs font-medium text-slate-400">Action<select value={draft.action} onChange={(event) => setDraft({ ...draft, action: event.target.value as ChannelPolicy['action'] })} className={inputClass}><option value="off">Allow / bypass</option><option value="audit">Detect</option><option value="warn">Ask</option><option value="block">{capability === 'access' ? 'Block' : 'Prevent on match'}</option></select></label><label className="text-xs font-medium text-slate-400">Logging<input value="Enabled — privacy-safe evidence" readOnly className={`${inputClass} text-slate-500`}/></label></div>
      {draft.action === 'warn' && <><label className="block text-xs font-medium text-slate-400">Warning text<textarea required maxLength={500} value={draft.warning_text} onChange={(event) => setDraft({ ...draft, warning_text: event.target.value })} className={`${inputClass} min-h-20 py-3`}/></label><label className="flex items-center gap-3 text-sm text-slate-300"><input type="checkbox" checked={draft.override_reason_required} onChange={(event) => setDraft({ ...draft, override_reason_required: event.target.checked })} className="size-4 accent-teal-300"/>Require justification before continuing</label></>}
      <label className="block text-xs font-medium text-slate-400">Comments<input maxLength={500} value={draft.comments} onChange={(event) => setDraft({ ...draft, comments: event.target.value })} placeholder="Add comment…" className={inputClass}/></label>
      <p className="rounded-lg border border-teal-300/15 bg-teal-300/[0.04] p-3 text-xs leading-5 text-slate-400">Object references expand into signed endpoint scope. Redact remains in Firewall policies; emulation and per-rule log suppression are not offered as unsupported browser controls.</p>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      <div className="flex justify-end gap-3 border-t border-slate-800 pt-5"><button type="button" disabled={pending} onClick={() => setOpen(false)} className="min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300">Cancel</button><button type="submit" disabled={pending || !draft.name.trim()} className="flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-5 text-sm font-semibold text-[#082023] disabled:opacity-50"><Copy size={15}/>{pending ? 'Saving…' : 'Save'}</button></div>
    </form></Drawer>}
  </section>
}
