import { useState } from 'react'
import type { BrowserSensorSettings as BrowserSensorSettingsDto, BrowserSensorSettingsUpdate, Endpoint } from './types'

export function BrowserSensorSettings({ settings, endpoints = [], onUpdate }: {
  settings: BrowserSensorSettingsDto
  endpoints?: Endpoint[]
  onUpdate: (patch: BrowserSensorSettingsUpdate) => Promise<void>
}) {
  const [mode, setMode] = useState(settings?.inspection_failure_mode || 'fail_open')
  const [navigation, setNavigation] = useState(settings?.navigation_enforcement_enabled === true)
  const [canaryIDs, setCanaryIDs] = useState<string[]>(settings?.navigation_enforcement_endpoint_ids || [])
  const [downloads, setDownloads] = useState(settings?.download_enforcement_enabled === true)
  const [query, setQuery] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const normalizedQuery = query.trim().toLowerCase()
  const filteredEndpoints = endpoints.filter((endpoint) => !normalizedQuery || `${endpoint.id} ${endpoint.hostname} ${endpoint.version}`.toLowerCase().includes(normalizedQuery))
  const toggleCanary = (id: string) => setCanaryIDs((current) => current.includes(id) ? current.filter((value) => value !== id) : [...current, id])
  const apply = async () => {
    setSaving(true); setError('')
    try { await onUpdate({ inspection_failure_mode: mode, navigation_enforcement_enabled: navigation, navigation_enforcement_endpoint_ids: canaryIDs, download_enforcement_enabled: downloads }) }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to apply browser setting') }
    finally { setSaving(false) }
  }
  return <section aria-label="Browser sensor settings" className="space-y-4 rounded-xl border border-slate-800 p-5">
    <div><h3 className="text-sm font-semibold text-slate-100">Browser inspection and interception rollout</h3><p className="mt-1 text-xs leading-5 text-slate-500">Failure behavior applies to unsupported, incomplete, paused, timed-out, or unavailable inspection. Navigation and download interception are separately signed and default off.</p></div>
    <label className="block text-sm text-slate-300">Inspection failure mode
      <select name="inspection_failure_mode" value={mode} onChange={(event) => setMode(event.target.value as typeof mode)} className="mt-2 block min-h-11 rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-slate-200">
        <option value="fail_open">Fail open</option>
        <option value="fail_closed">Fail closed</option>
      </select>
    </label>
    <div className="space-y-3 rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-4">
      <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-200"><input type="checkbox" checked={navigation} onChange={(event) => { setNavigation(event.target.checked); if (event.target.checked) setCanaryIDs([]) }} className="mt-1 size-4 accent-teal-300"/><span><span className="block font-medium">Enable pre-delivery navigation interception globally</span><span className="mt-1 block text-xs leading-5 text-amber-200">All endpoints receive navigation enforcement. Use the canary selector below instead for a controlled rollout. The canary list must be empty before global enablement.</span></span></label>
      {!navigation && <div className="rounded-lg border border-slate-700 bg-[#0b1721] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2"><div><h4 className="text-sm font-medium text-slate-100">Canary endpoints</h4><p className="mt-1 text-xs leading-5 text-slate-400">While global navigation is off, only selected endpoints receive signed navigation enforcement. Clear the list to roll back.</p></div><span className="text-xs text-teal-200">{canaryIDs.length} selected</span></div>
        <input aria-label="Search endpoints" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search endpoints" className="mt-3 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200 placeholder:text-slate-600"/>
        <div className="mt-3 max-h-64 space-y-2 overflow-y-auto pr-1">
          {filteredEndpoints.map((endpoint) => <label key={endpoint.id} className="flex min-h-11 cursor-pointer items-start gap-3 rounded-lg border border-slate-800 bg-[#0d1b25] p-3 text-sm text-slate-200"><input type="checkbox" checked={canaryIDs.includes(endpoint.id)} onChange={() => toggleCanary(endpoint.id)} className="mt-1 size-4 accent-teal-300"/><span className="min-w-0"><span className="block break-words font-medium">{endpoint.id} · {endpoint.hostname}</span><span className="mt-1 block text-xs text-slate-500">Agent {endpoint.version || 'unknown'} · {endpoint.status || 'unknown'}</span></span></label>)}
          {filteredEndpoints.length === 0 && <p className="p-3 text-sm text-slate-500">No endpoints match this search.</p>}
        </div>
      </div>}
      <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-200"><input type="checkbox" checked={downloads} onChange={(event) => setDownloads(event.target.checked)} className="mt-1 size-4 accent-teal-300"/><span><span className="block font-medium">Enable local download containment</span><span className="mt-1 block text-xs leading-5 text-amber-200">Pauses supported browser downloads for metadata policy, then resumes or cancels. This is not pre-delivery file-content inspection.</span></span></label>
    </div>
    {error && <div role="alert" className="text-sm text-red-200">{error}</div>}
    <button type="button" disabled={saving} onClick={() => { void apply() }} className="min-h-11 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:opacity-40">{saving ? 'Applying…' : 'Apply browser settings'}</button>
  </section>
}
