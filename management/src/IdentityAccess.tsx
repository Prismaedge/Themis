import { useState } from 'react'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { Drawer } from './components/UI'
import type { ChannelPolicy, IdentityAccess, IdentityObjectInput, IdentityObjectKind, IdentityGroup, IdentityUser, ManagedApplication } from './types'

type Section = 'users' | 'groups' | 'applications'
type Editable = IdentityUser | IdentityGroup | ManagedApplication

const sections = [
  ['users', 'Directory users'], ['groups', 'Groups'], ['applications', 'Managed applications'],
] as const

function usedIn(section: Section, id: string, policies: ChannelPolicy[]) {
  if (section === 'groups') return policies.filter((policy) => policy.endpoint_group_ids.includes(id))
  if (section === 'applications') return policies.filter((policy) => policy.managed_application_ids.includes(id))
  return []
}

export function IdentityAccessView({ identity, policies, onSave, onDelete, onSaveConfig }: {
  identity: IdentityAccess; policies: ChannelPolicy[]
  onSave: (kind: IdentityObjectKind, input: IdentityObjectInput, id?: string) => Promise<void>
  onDelete: (kind: IdentityObjectKind, id: string) => Promise<void>
  onSaveConfig: (id: string, identifiers: string[]) => Promise<void>
}) {
  const [section, setSection] = useState<Section>('users')
  const [editing, setEditing] = useState<Editable | null>(null)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [subject, setSubject] = useState('')
  const [email, setEmail] = useState('')
  const [phone, setPhone] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [description, setDescription] = useState('')
  const [memberIDs, setMemberIDs] = useState<string[]>([])
  const [identifiers, setIdentifiers] = useState('')
  const [mainURL, setMainURL] = useState('')
  const [relatedURLs, setRelatedURLs] = useState('')
  const [comments, setComments] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const items: Editable[] = section === 'users' ? identity.users : section === 'groups' ? identity.groups : identity.managed_applications

  const reset = () => {
    setName(''); setSubject(''); setEmail(''); setPhone(''); setEnabled(true); setDescription(''); setMemberIDs([])
    setIdentifiers(''); setMainURL(''); setRelatedURLs(''); setComments(''); setError('')
  }
  const openNew = () => { setEditing(null); reset(); setOpen(true) }
  const openEdit = (item: Editable) => {
    reset(); setEditing(item); setName(item.name); setComments(item.comments)
    if ('subject' in item) { setSubject(item.subject); setEmail(item.email); setPhone(item.phone); setEnabled(item.enabled) }
    if ('member_ids' in item) { setDescription(item.description); setMemberIDs(item.member_ids) }
    if ('organization_identifiers' in item) { setIdentifiers(item.organization_identifiers.join('\n')); setMainURL(item.main_url); setRelatedURLs(item.related_urls.join('\n')) }
    setOpen(true)
  }
  const save = async (event: React.FormEvent) => {
    event.preventDefault(); setPending(true); setError('')
    try {
      if (section === 'applications' && editing && 'organization_identifiers' in editing && editing.type === 'configured') {
        await onSaveConfig(editing.id, identifiers.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean))
      } else {
        const input: IdentityObjectInput = { name: name.trim(), comments: comments.trim() }
        if (section === 'users') Object.assign(input, { subject: subject.trim(), email: email.trim(), phone: phone.trim(), enabled })
        if (section === 'groups') Object.assign(input, { description: description.trim(), member_ids: memberIDs })
        if (section === 'applications') Object.assign(input, { type: 'custom', organization_identifiers: [], main_url: mainURL.trim(), related_urls: relatedURLs.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean).slice(0, 5) })
        await onSave(section === 'applications' ? 'managed-applications' : section, input, editing?.id)
      }
      setOpen(false)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Identity object save failed') } finally { setPending(false) }
  }
  const remove = async (item: Editable) => {
    if (!window.confirm(`Delete “${item.name}”?`)) return
    setPending(true); setError('')
    try { await onDelete(section === 'applications' ? 'managed-applications' : section, item.id) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Identity object deletion failed') } finally { setPending(false) }
  }
  const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 focus:border-teal-300/60 focus:outline-none'

  return <section className="space-y-4" aria-label="Identity and managed applications">
    <div className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-[#09141d] p-2" role="tablist" aria-label="Identity workspace">{sections.map(([id, label]) => <button key={id} type="button" role="tab" aria-selected={section === id} onClick={() => setSection(id)} className={`min-h-11 rounded-lg px-4 text-sm ${section === id ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400 hover:bg-slate-800/60'}`}>{label}</button>)}</div>
    <div className="flex flex-wrap items-center justify-between gap-3"><p className="max-w-3xl text-xs leading-5 text-slate-500">{section === 'users' ? 'Directory identities used by groups and signed endpoint scope. No console login or external IdP synchronization is implied.' : section === 'groups' ? 'Group membership expands into signed endpoint_users while native endpoint_groups remain available.' : 'Configured applications use organization identifiers. Custom applications expand their main and related URLs into signed destinations.'}</p><button type="button" onClick={openNew} className="flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023]"><Plus size={16}/>{section === 'users' ? 'Add user' : section === 'groups' ? 'Create group' : 'Add application'}</button></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[900px] text-left text-sm"><thead><tr className="bg-[#0b1721] text-[11px] uppercase tracking-wider text-slate-500"><th className="px-4 py-3 font-medium">Name</th><th className="px-3 py-3 font-medium">{section === 'users' ? 'Subject / contact' : section === 'groups' ? 'Members' : 'Identifiers / URLs'}</th><th className="px-3 py-3 font-medium">Used in Policies</th><th className="px-3 py-3 font-medium">Last modified</th><th className="px-4 py-3 text-right font-medium">Actions</th></tr></thead><tbody>{items.map((item) => {
      const used = usedIn(section, item.id, policies)
      const immutable = section === 'applications' && 'organization_identifiers' in item && item.type === 'configured'
      return <tr key={item.id} className="border-t border-slate-800/70"><td className="px-4 py-3"><div className="font-medium text-slate-200">{item.name}</div><div className="mt-1 text-xs text-slate-500">{item.comments || (immutable ? 'Configured application' : 'Custom object')}</div></td><td className="max-w-md px-3 py-3 text-xs text-slate-400">{'subject' in item ? <><div>{item.subject}</div><div className="mt-1 text-slate-500">{item.email || 'No email'} · {item.enabled ? 'Enabled' : 'Disabled'}</div></> : 'member_ids' in item ? <><div>{item.member_ids.length} member(s)</div><div className="mt-1 text-slate-500">{item.description || 'No description'}</div></> : <><div>{item.organization_identifiers.join(', ') || 'No organization identifiers'}</div><div className="mt-1 break-all text-slate-500">{item.main_url}{item.related_urls.length ? ` · ${item.related_urls.length} related` : ''}</div></>}</td><td className="max-w-56 px-3 py-3 text-xs text-slate-400">{used.map((policy) => policy.name).join(', ') || 'Not used'}</td><td className="px-3 py-3 text-xs text-slate-500">{item.updated_at ? new Date(item.updated_at).toLocaleString() : 'Built in'}</td><td className="px-4 py-3 text-right"><div className="flex justify-end gap-2"><button type="button" aria-label={`Edit ${item.name}`} onClick={() => openEdit(item)} className="inline-grid size-9 place-items-center rounded-lg border border-slate-700 text-slate-300"><Pencil size={15}/></button><button type="button" aria-label={`Delete ${item.name}`} disabled={immutable || used.length > 0 || pending} title={used.length ? 'Remove policy references before deletion.' : ''} onClick={() => void remove(item)} className="inline-grid size-9 place-items-center rounded-lg border border-red-300/25 text-red-200 disabled:opacity-30"><Trash2 size={15}/></button></div></td></tr>
    })}</tbody></table>{!items.length && <div className="p-10 text-center text-sm text-slate-500">No objects created yet.</div>}</div>

    {open && <Drawer title={editing ? `Edit ${editing.name}` : section === 'users' ? 'Add user' : section === 'groups' ? 'Create group' : 'Add application'} onClose={() => !pending && setOpen(false)}><form onSubmit={(event) => void save(event)} className="space-y-5">
      <label className="block text-xs font-medium text-slate-400">Name<input required maxLength={128} autoFocus readOnly={section === 'applications' && Boolean(editing && 'organization_identifiers' in editing && editing.type === 'configured')} value={name} onChange={(event) => setName(event.target.value)} className={`${inputClass} read-only:text-slate-500`}/></label>
      {section === 'users' && <><label className="block text-xs font-medium text-slate-400">Subject (email or DOMAIN\user)<input required maxLength={128} value={subject} onChange={(event) => setSubject(event.target.value)} placeholder={'user@example.com or DOMAIN\\user'} className={inputClass}/></label><label className="block text-xs font-medium text-slate-400">Email<input type="email" value={email} onChange={(event) => setEmail(event.target.value)} className={inputClass}/></label><label className="block text-xs font-medium text-slate-400">Phone<input maxLength={64} value={phone} onChange={(event) => setPhone(event.target.value)} className={inputClass}/></label><label className="flex items-center gap-3 text-sm text-slate-300"><input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} className="size-4 accent-teal-300"/>Enabled for signed group expansion</label></>}
      {section === 'groups' && <><label className="block text-xs font-medium text-slate-400">Description<input maxLength={500} value={description} onChange={(event) => setDescription(event.target.value)} className={inputClass}/></label><fieldset><legend className="text-xs font-medium text-slate-400">Members</legend><div className="mt-2 max-h-56 space-y-2 overflow-y-auto rounded-lg border border-slate-800 p-3">{identity.users.map((user) => <label key={user.id} className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" className="accent-teal-300" checked={memberIDs.includes(user.id)} onChange={(event) => setMemberIDs(event.target.checked ? [...memberIDs, user.id] : memberIDs.filter((id) => id !== user.id))}/>{user.name}<span className="text-xs text-slate-500">{user.subject}</span></label>)}{!identity.users.length && <p className="text-xs text-slate-500">Create directory users first.</p>}</div></fieldset></>}
      {section === 'applications' && editing && 'organization_identifiers' in editing && editing.type === 'configured' ? <label className="block text-xs font-medium text-slate-400">Organization identifiers<textarea value={identifiers} onChange={(event) => setIdentifiers(event.target.value)} placeholder={'example.com\norg-tenant-id'} className={`${inputClass} min-h-28 py-3 font-mono text-xs`}/></label> : section === 'applications' && <><label className="block text-xs font-medium text-slate-400">Main URL<input required value={mainURL} onChange={(event) => setMainURL(event.target.value)} placeholder="https://ai.example.com" className={inputClass}/></label><label className="block text-xs font-medium text-slate-400">Related URLs (up to 5)<textarea value={relatedURLs} onChange={(event) => setRelatedURLs(event.target.value)} placeholder={'https://ai-eu.example.com\nhttps://ai-us.example.com'} className={`${inputClass} min-h-28 py-3 font-mono text-xs`}/></label></>}
      {!(section === 'applications' && editing && 'organization_identifiers' in editing && editing.type === 'configured') && <label className="block text-xs font-medium text-slate-400">Comments<input maxLength={500} value={comments} onChange={(event) => setComments(event.target.value)} className={inputClass}/></label>}
      <p className="rounded-lg border border-teal-300/15 bg-teal-300/[0.04] p-3 text-xs leading-5 text-slate-400">Changes affect future signed policy manifests. Existing object references are validated before deletion.</p>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      <div className="flex justify-end gap-3 border-t border-slate-800 pt-5"><button type="button" disabled={pending} onClick={() => setOpen(false)} className="min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300">Cancel</button><button type="submit" disabled={pending || !name.trim()} className="min-h-11 rounded-lg bg-teal-300 px-5 text-sm font-semibold text-[#082023] disabled:opacity-50">{pending ? 'Saving…' : 'Save'}</button></div>
    </form></Drawer>}
  </section>
}
