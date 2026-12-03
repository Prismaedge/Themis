import { useState } from 'react'
import { ChevronDown, Settings2 } from 'lucide-react'
import { Panel } from './components/UI'
import type { GuardrailModelConfig, GuardrailSettings } from './types'

const defaults: GuardrailModelConfig = { temperature: 0, seed: 42, num_predict: 192, num_context: 4096, threads: 16, timeout_seconds: 300, keep_alive_seconds: 3600, max_runes: 6000, finding_confidence: 0.6, thinking: false }
const numericFields: { key: keyof GuardrailModelConfig; label: string; min: number; max: number; step: number; help: string }[] = [
  { key: 'temperature', label: 'Temperature', min: 0, max: 1, step: 0.05, help: '0 gives deterministic classification when supported.' },
  { key: 'seed', label: 'Random seed', min: 0, max: 2147483647, step: 1, help: 'Reproducible seed for repeatable evaluations.' },
  { key: 'num_predict', label: 'Maximum output tokens', min: 64, max: 512, step: 32, help: 'Bounds the final structured response.' },
  { key: 'num_context', label: 'Context tokens', min: 1024, max: 8192, step: 1024, help: 'Larger contexts increase memory use.' },
  { key: 'threads', label: 'CPU threads', min: 1, max: 16, step: 1, help: 'Limited to the 16-CPU model container.' },
  { key: 'timeout_seconds', label: 'Inference timeout (seconds)', min: 30, max: 300, step: 10, help: 'Maximum wait for a shadow evaluation.' },
  { key: 'keep_alive_seconds', label: 'Model keep-alive (seconds)', min: 60, max: 86400, step: 600, help: 'Keeps the model loaded to avoid cold starts; longer values reserve memory.' },
  { key: 'max_runes', label: 'Maximum content characters', min: 500, max: 6000, step: 500, help: 'Bounds redacted content sent to the model.' },
  { key: 'finding_confidence', label: 'Minimum finding confidence', min: 0.35, max: 0.95, step: 0.05, help: 'Minimum model confidence for shadow findings; not a calibrated leak probability.' },
]

export function GuardrailModelSettings({ settings, onUpdate }: { settings: GuardrailSettings; onUpdate: (patch: Partial<GuardrailModelConfig>) => Promise<void> }) {
  const [expanded, setExpanded] = useState(false)
  const [values, setValues] = useState<GuardrailModelConfig>({ ...defaults, ...settings })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [applied, setApplied] = useState('')
  const apply = async (patch: Partial<GuardrailModelConfig>) => {
    setSaving(true); setError(''); setApplied('')
    try { await onUpdate(patch); setApplied('Model settings applied to subsequent shadow evaluations and persisted.') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to apply model settings') }
    finally { setSaving(false) }
  }
  return <Panel title="AI Guardrail model settings" detail="Bounded Qwen3 inference and shadow-finding controls" action={<button type="button" aria-expanded={expanded} aria-controls="guardrail-model-form" onClick={() => setExpanded((value) => !value)} className="flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 hover:border-teal-300/50"><Settings2 size={15}/>{expanded ? 'Hide settings' : 'Configure'}<ChevronDown size={14} className={`transition-transform ${expanded ? 'rotate-180' : ''}`}/></button>}>
    {expanded && <form id="guardrail-model-form" onSubmit={(event) => { event.preventDefault(); void apply(values) }} className="space-y-5 p-5">
      <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-4">{numericFields.map((field) => <label key={field.key} className="block text-sm font-medium text-slate-300">{field.label}
        <input type="number" required min={field.min} max={field.max} step={field.step} value={Number(values[field.key])} onChange={(event) => setValues((current) => ({ ...current, [field.key]: Number(event.target.value) }))} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200"/>
        <span className="mt-2 block text-xs leading-5 text-slate-500">{field.help}</span>
      </label>)}</div>
      <label className="flex min-h-11 max-w-xl items-center justify-between gap-4 rounded-lg border border-slate-700/60 p-3 text-sm text-slate-300"><span><span className="block font-medium">Qwen3 thinking output</span><span className="mt-1 block text-xs text-slate-500">Disabled by default for low-latency structured classification. Enable only with a sufficient output budget.</span></span><input type="checkbox" checked={values.thinking} onChange={(event) => setValues((current) => ({ ...current, thinking: event.target.checked }))} className="size-5 accent-teal-300"/></label>
      <div className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-4 text-xs leading-5 text-slate-400">Changes affect subsequent shadow evaluations only. They do not enable blocking. Finding confidence is model-reported evidence strength with detector metadata, not a calibrated probability of data leakage.</div>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      {applied && <div role="status" className="rounded-lg border border-teal-300/25 bg-teal-300/10 p-3 text-sm text-teal-200">{applied}</div>}
      <div className="flex flex-wrap items-center gap-3">
        <button type="submit" disabled={saving} className="min-h-11 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:cursor-not-allowed disabled:opacity-40">{saving ? 'Applying…' : 'Apply model settings'}</button>
        <button type="button" disabled={saving} onClick={() => { setValues({ ...defaults }); void apply({ ...defaults }) }} className="min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300 hover:border-teal-300/50 disabled:opacity-40">Restore model defaults</button>
        {settings.updated_at && <span className="text-xs text-slate-500">Last applied {new Date(settings.updated_at).toLocaleString()}</span>}
      </div>
    </form>}
  </Panel>
}
