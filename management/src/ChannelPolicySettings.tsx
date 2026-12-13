import { useState } from 'react'
import type { ChannelPolicy } from './types'

const actions = [
  ['audit', 'Audit'],
  ['warn', 'Warn'],
  ['block', 'Block'],
  ['off', 'Off'],
] as const

const listText = (value: string) => value.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean)
const listValue = (value: string[]) => value.join('\n')

export function ChannelPolicySettings({ policies, onUpdate }: {
  policies: ChannelPolicy[]
  onUpdate: (id: string, patch: Partial<Pick<ChannelPolicy, 'enabled' | 'action' | 'activity_actions' | 'entity_categories' | 'endpoint_users' | 'endpoint_groups' | 'providers' | 'destinations' | 'file_extensions' | 'risk_categories' | 'warning_text' | 'policy_url' | 'override_allowed' | 'override_reason_required'>>) => Promise<void>
}) {
  const [error, setError] = useState('')
  const update = async (id: string, patch: Parameters<typeof onUpdate>[1]) => {
    setError('')
    try { await onUpdate(id, patch) }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to update channel policy') }
  }
  const scopeEditor = (policy: ChannelPolicy, key: 'activity_actions' | 'entity_categories' | 'endpoint_users' | 'endpoint_groups' | 'providers' | 'destinations' | 'file_extensions' | 'risk_categories', label: string) => <label className="block text-xs font-medium text-slate-400">{label}<textarea name={`${policy.id}-${key}`} defaultValue={listValue(policy[key])} onBlur={(event) => { const value = listText(event.target.value); if (value.join('\n') !== policy[key].join('\n')) void update(policy.id, { [key]: value }) }} className="mt-2 min-h-20 w-full rounded-lg border border-slate-700 bg-[#0b1721] p-3 font-mono text-xs text-slate-200"/></label>
  return <section aria-label="Channel policy settings" className="space-y-4 rounded-xl border border-slate-800 p-5">
    <div>
      <h3 className="text-sm font-semibold text-slate-100">Endpoint channel policy</h3>
      <p className="mt-1 text-xs leading-5 text-slate-500">Audit, Warn, Block, or Off controls are signed and rolled out separately from browser inspection failure mode.</p>
    </div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    <div className="divide-y divide-slate-800">
      {policies.map((policy) => <div key={`${policy.id}-${policy.updated_at}`} className="grid gap-4 py-4 lg:grid-cols-[minmax(0,1fr)_130px_150px] lg:items-start">
        <div>
          <div className="flex flex-wrap items-center gap-2"><h4 className="text-sm font-medium text-slate-100">{policy.name}</h4><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-400">{policy.channel.replace('_', ' ')}</span></div>
          <p className="mt-1 text-xs text-slate-500">Priority #{policy.priority} · Minimum agent v{policy.minimum_agent_version}</p>
        </div>
        <label className="flex min-h-11 items-center justify-between gap-3 text-sm text-slate-300"><span>Enabled</span><button type="button" role="switch" aria-checked={policy.enabled} aria-label={`${policy.name} enabled`} onClick={() => { void update(policy.id, { enabled: !policy.enabled }) }} className={`relative h-7 w-12 rounded-full transition ${policy.enabled ? 'bg-teal-300' : 'bg-slate-700'}`}><span className={`absolute top-1 size-5 rounded-full bg-[#071018] transition-transform ${policy.enabled ? 'translate-x-6' : 'translate-x-1'}`}/></button></label>
        <select aria-label={`${policy.name} action`} disabled={!policy.enabled} value={policy.action} onChange={(event) => { void update(policy.id, { action: event.target.value as ChannelPolicy['action'] }) }} className="min-h-11 rounded-lg border border-slate-600 bg-[#0e1d28] px-3 text-sm text-slate-200 disabled:cursor-not-allowed disabled:opacity-40">{actions.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
        <details className="rounded-lg border border-slate-800 bg-[#0b1721] p-4 lg:col-span-3">
          <summary className="min-h-11 cursor-pointer text-sm font-medium text-slate-200">Scope and evidence controls</summary>
          <div className="mt-4 grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {scopeEditor(policy, 'activity_actions', 'Activity actions')}
            {scopeEditor(policy, 'entity_categories', 'Data categories / entities')}
            {scopeEditor(policy, 'endpoint_users', 'Endpoint users')}
            {scopeEditor(policy, 'endpoint_groups', 'Endpoint groups')}
            {scopeEditor(policy, 'providers', 'Providers')}
            {scopeEditor(policy, 'destinations', 'Destinations / URL patterns')}
            {scopeEditor(policy, 'file_extensions', 'File extensions')}
            {scopeEditor(policy, 'risk_categories', 'Risk categories / reputation verdicts')}
          </div>
          <p className="mt-3 text-xs leading-5 text-slate-500">Empty scope fields match all values. Warn and Block require a finding except for web-access rules or rules scoped to file extensions.</p>
        </details>
        {policy.action === 'warn' && <div className="grid gap-3 rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-4 lg:col-span-3">
          <label className="block text-xs font-medium text-slate-400">Warning text<textarea name={`${policy.id}-warning`} defaultValue={policy.warning_text} onBlur={(event) => { if (event.target.value !== policy.warning_text) void update(policy.id, { warning_text: event.target.value }) }} className="mt-2 min-h-20 w-full rounded-lg border border-slate-700 bg-[#0b1721] p-3 text-sm text-slate-200"/></label>
          <label className="block text-xs font-medium text-slate-400">Policy link<input name={`${policy.id}-policy-url`} type="url" defaultValue={policy.policy_url} onBlur={(event) => { if (event.target.value !== policy.policy_url) void update(policy.id, { policy_url: event.target.value }) }} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200"/></label>
          <div className="flex flex-wrap gap-4 text-sm text-slate-300">
            <label className="flex min-h-11 items-center gap-2"><input type="checkbox" checked={policy.override_allowed} onChange={(event) => { void update(policy.id, { override_allowed: event.target.checked }) }}/>Allow controlled override</label>
            <label className="flex min-h-11 items-center gap-2"><input type="checkbox" checked={policy.override_reason_required} disabled={!policy.override_allowed} onChange={(event) => { void update(policy.id, { override_reason_required: event.target.checked }) }}/>Require justification</label>
          </div>
        </div>}
      </div>)}
    </div>
  </section>
}
