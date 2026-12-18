import { useState } from 'react'
import { AlertTriangle, Ban, CheckCircle2, Download, FileWarning, Globe2, KeyRound, ShieldCheck, Upload, UserCheck } from 'lucide-react'
import type { api } from './api'
import { BrowserEvents } from './BrowserEvents'
import { BrowserObjectsView } from './BrowserObjects'
import { BrowserPolicyRules } from './BrowserPolicyRules'
import type { BrowserObjectKind, BrowserObjects, ChannelPolicy, IdentityAccess, ThemisEvent } from './types'

export type BrowserSection = 'access' | 'browsing' | 'dlp' | 'events' | 'internal-assets' | 'file-profiles' | 'data-types'
type UpdatePolicy = (id: string, patch: Parameters<typeof api.updateChannelPolicy>[1]) => Promise<void>

function scenarioCapability(section: BrowserSection): 'access' | 'browsing' | 'dlp' | null {
  return ['access', 'browsing', 'dlp'].includes(section) ? section as 'access' | 'browsing' | 'dlp' : null
}

function ScenarioCard({ title, description, status, icon: Icon, children }: {
  title: string; description: string; status: string; icon: typeof Globe2; children?: React.ReactNode
}) {
  return <article className="rounded-xl border border-slate-800 bg-[#0b1721] p-5">
    <div className="flex items-start justify-between gap-4"><div className="flex items-start gap-3"><div className="grid size-10 shrink-0 place-items-center rounded-lg bg-teal-300/10 text-teal-200"><Icon size={19}/></div><div><h3 className="text-sm font-semibold text-slate-100">{title}</h3><p className="mt-2 text-xs leading-5 text-slate-500">{description}</p></div></div><span className="shrink-0 rounded-full bg-slate-800 px-2.5 py-1 text-[10px] uppercase tracking-wider text-slate-400">{status}</span></div>
    {children && <div className="mt-5">{children}</div>}
  </article>
}

export function WebSecurityConsole({ section, policies, objects, identity, events, query, onUpdate, onCreate, onClone, onMove, onDelete, onSaveObject, onDeleteObject, onEvent }: {
  section: BrowserSection; policies: ChannelPolicy[]; objects: BrowserObjects; identity: IdentityAccess; events: ThemisEvent[]; query: string
  onUpdate: UpdatePolicy; onCreate: (input: Parameters<typeof api.createChannelPolicy>[0]) => Promise<void>
  onClone: (id: string, position: 'above' | 'below') => Promise<void>; onMove: (id: string, direction: 'up' | 'down', targetID?: string) => Promise<void>
  onDelete: (id: string) => Promise<void>; onSaveObject: (kind: BrowserObjectKind, input: Parameters<typeof api.saveBrowserObject>[1], id?: string) => Promise<void>
  onDeleteObject: (kind: BrowserObjectKind, id: string) => Promise<void>; onEvent: (event: ThemisEvent) => void
}) {
  const [pending, setPending] = useState('')
  const [error, setError] = useState('')
  const upload = policies.find((policy) => policy.id === 'browser-uploads')
  const web = policies.find((policy) => policy.id === 'web-access')
  const downloads = policies.find((policy) => policy.id === 'browser-downloads')
  const capability = scenarioCapability(section)
  const update = async (id: string, patch: Parameters<UpdatePolicy>[1]) => {
    setPending(id); setError('')
    try { await onUpdate(id, patch) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Policy update failed') } finally { setPending('') }
  }
  const uploadAction = (action: 'warn' | 'block') => {
    if (!upload) return
    void update(upload.id, { enabled: true, action, warning_text: 'Sensitive content may be leaving the approved boundary.', override_allowed: true, override_reason_required: true })
  }
  const ruleProps = { policies, objects, identity, onCreate, onUpdate, onClone, onMove, onDelete }

  return <div className="space-y-5">
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {capability && <BrowserPolicyRules capability={capability} {...ruleProps}/>}

    {section === 'access' && <div className="grid gap-4 xl:grid-cols-2">
      <ScenarioCard title="Ask Before Access" description="Controlled exception with justification for a restricted destination." status="Exception API ready" icon={UserCheck}><p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs leading-5 text-amber-200">The local endpoint offers expiring, policy-bound controlled exceptions with hashed justification. A navigation adapter is still required to display an interactive browser prompt.</p></ScenarioCard>
      <ScenarioCard title="Block High-Risk Destinations" description="Strict destination enforcement for mediated HTTP flows." status={web?.enabled && web.action === 'block' ? 'Blocking' : 'Configured rule required'} icon={Ban}><p className="text-xs leading-5 text-slate-500">Category/reputation-based gambling, phishing, and unknown-site classification requires a verdict provider.</p>{web && <button type="button" disabled={!web.destinations.length || pending === web.id} title={!web.destinations.length ? 'Configure at least one destination before enabling a block rule.' : ''} onClick={() => void update(web.id, { enabled: true, action: 'block', activity_actions: ['connect'] })} className="mt-3 min-h-10 rounded-lg border border-red-300/30 px-3 text-xs font-medium text-red-200 disabled:cursor-not-allowed disabled:opacity-40">{web.destinations.length ? 'Enable destination block' : 'Configure destinations first'}</button>}</ScenarioCard>
    </div>}

    {section === 'browsing' && <div className="grid gap-4 xl:grid-cols-2">
      <ScenarioCard title="Password Reuse — Ask" description="Password-field metadata on a non-approved destination; password content must never leave the endpoint." status="Decision API ready" icon={KeyRound}><p className="text-xs leading-5 text-slate-500">The endpoint accepts password-field submission metadata and rejects password content. A browser password-field sensor is still required; approved destinations use ordered Off exceptions.</p></ScenarioCard>
      <ScenarioCard title="Prevent Phishing Site Access" description="Real-time prevention requires a verified phishing or malicious-site verdict." status="Decision API ready" icon={ShieldCheck}><p className="text-xs leading-5 text-slate-500">The endpoint enforces supplied phishing/malicious verdict categories. A verified reputation provider is still required; ordinary URL rules are not relabeled as phishing analysis.</p></ScenarioCard>
    </div>}

    {section === 'dlp' && <div className="space-y-4"><div className="grid gap-4 xl:grid-cols-2">
      <ScenarioCard title="Ask about Sensitive Data Upload" description="Hold a supported browser upload and require a policy-bound user decision." status={upload?.enabled && upload.action === 'warn' ? 'Ask enabled' : 'Available'} icon={Upload}><button type="button" disabled={!upload || pending === upload.id} onClick={() => uploadAction('warn')} className="min-h-10 rounded-lg border border-amber-300/30 px-3 text-xs font-medium text-amber-200 disabled:opacity-40">Enable Ask with justification</button></ScenarioCard>
      <ScenarioCard title="Prevent Confidential Data Upload" description="Block supported browser uploads when signed DLP rules match." status={upload?.enabled && upload.action === 'block' ? 'Prevent enabled' : 'Available'} icon={FileWarning}><button type="button" disabled={!upload || pending === upload.id} onClick={() => uploadAction('block')} className="min-h-10 rounded-lg border border-red-300/30 px-3 text-xs font-medium text-red-200 disabled:opacity-40">Enable Prevent</button></ScenarioCard>
    </div><div className="rounded-xl border border-slate-800 p-5"><h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><CheckCircle2 size={17} className="text-teal-300"/>Evidence and coverage</h3><p className="mt-3 text-xs leading-5 text-slate-500"><Download size={14} className="mr-1 inline"/>{downloads?.file_extensions.length ? `Download metadata rules: ${downloads.file_extensions.join(', ')}` : 'Download rules apply only to mediated or explicitly submitted activity.'}</p><p className="mt-2 flex items-start gap-2 text-xs leading-5 text-slate-500"><AlertTriangle size={15} className="mt-0.5 shrink-0"/>Paste inspection requires agent 0.1.25+ and the corresponding Browser Sensor. Per-rule log suppression and emulation are not available. Redact remains available through Firewall policies.</p></div></div>}

    {section === 'events' && <BrowserEvents events={events} policies={policies} query={query} onEvent={onEvent}/>}
    {['internal-assets', 'file-profiles', 'data-types'].includes(section) && <BrowserObjectsView kind={section as BrowserObjectKind} objects={objects} policies={policies} onSave={onSaveObject} onDelete={onDeleteObject}/>}
  </div>
}
