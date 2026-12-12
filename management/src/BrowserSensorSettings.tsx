import { useState } from 'react'
import type { BrowserSensorSettings as BrowserSensorSettingsDto } from './types'

export function BrowserSensorSettings({ settings, onUpdate }: {
  settings: BrowserSensorSettingsDto
  onUpdate: (patch: { inspection_failure_mode: 'fail_open' | 'fail_closed' }) => Promise<void>
}) {
  const [mode, setMode] = useState(settings?.inspection_failure_mode || 'fail_open')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const apply = async () => {
    setSaving(true); setError('')
    try { await onUpdate({ inspection_failure_mode: mode }) }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to apply browser setting') }
    finally { setSaving(false) }
  }
  return <section aria-label="Browser sensor settings" className="space-y-3 rounded-xl border border-slate-800 p-5">
    <h3 className="text-sm font-semibold text-slate-100">Browser upload inspection failure mode</h3>
    <p className="text-xs text-slate-500">Used only for unsupported, incomplete, paused, timed-out, or unavailable attachment inspection under block policy.</p>
    <label className="block text-sm text-slate-300">Inspection failure mode
      <select name="inspection_failure_mode" value={mode} onChange={(event) => setMode(event.target.value as typeof mode)} className="mt-2 block min-h-11 rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-slate-200">
        <option value="fail_open">Fail open</option>
        <option value="fail_closed">Fail closed</option>
      </select>
    </label>
    {error && <div role="alert" className="text-sm text-red-200">{error}</div>}
    <button type="button" disabled={saving} onClick={() => { void apply() }} className="min-h-11 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:opacity-40">{saving ? 'Applying…' : 'Apply browser setting'}</button>
  </section>
}
