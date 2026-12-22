import { useState } from 'react'
import type { BrowserSensorSettings as BrowserSensorSettingsDto, BrowserSensorSettingsUpdate } from './types'

export function BrowserSensorSettings({ settings, onUpdate }: {
  settings: BrowserSensorSettingsDto
  onUpdate: (patch: BrowserSensorSettingsUpdate) => Promise<void>
}) {
  const [mode, setMode] = useState(settings?.inspection_failure_mode || 'fail_open')
  const [navigation, setNavigation] = useState(settings?.navigation_enforcement_enabled === true)
  const [downloads, setDownloads] = useState(settings?.download_enforcement_enabled === true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const apply = async () => {
    setSaving(true); setError('')
    try { await onUpdate({ inspection_failure_mode: mode, navigation_enforcement_enabled: navigation, download_enforcement_enabled: downloads }) }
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
      <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-200"><input type="checkbox" checked={navigation} onChange={(event) => setNavigation(event.target.checked)} className="mt-1 size-4 accent-teal-300"/><span><span className="block font-medium">Enable pre-delivery navigation interception</span><span className="mt-1 block text-xs leading-5 text-amber-200">Requires Browser Sensor 0.2.0, agent 0.1.26, and successful Chrome/Edge acceptance. Leave off while acceptance is outstanding.</span></span></label>
      <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-200"><input type="checkbox" checked={downloads} onChange={(event) => setDownloads(event.target.checked)} className="mt-1 size-4 accent-teal-300"/><span><span className="block font-medium">Enable local download containment</span><span className="mt-1 block text-xs leading-5 text-amber-200">Pauses supported browser downloads for metadata policy, then resumes or cancels. This is not pre-delivery file-content inspection.</span></span></label>
    </div>
    {error && <div role="alert" className="text-sm text-red-200">{error}</div>}
    <button type="button" disabled={saving} onClick={() => { void apply() }} className="min-h-11 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:opacity-40">{saving ? 'Applying…' : 'Apply browser settings'}</button>
  </section>
}
