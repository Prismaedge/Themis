import { Database } from 'lucide-react'
import type { GuardrailModelConfig, GuardrailSettings, Policy, PresidioSettings, BrowserSensorSettings as BrowserSensorSettingsDto, BrowserSensorSettingsUpdate, Endpoint, UrlVerdictSettings as UrlVerdictSettingsDto } from './types'
import { Panel } from './components/UI'
import { GuardrailModelSettings } from './GuardrailSettings'
import { PresidioAdvancedSettings } from './PresidioSettings'
import { BrowserSensorSettings } from './BrowserSensorSettings'
import { UrlVerdictSettings } from './UrlVerdictSettings'
import { ReviewedUrlClassifications } from './ReviewedUrlClassifications'
import { AiTrainingFeedback } from './AiTrainingFeedback'

const sensors = [
  ['Browser sensor', 'Gemini and Copilot prompts, file selection, and drag-and-drop uploads in Chrome and Edge.'],
  ['Central network mediation', 'HTTP, MCP, and WebSocket inspection through the central Pipelock gateway.'],
  ['Native endpoint channels', 'Clipboard, USB, file-access, print, and desktop-application channel policies.'],
  ['Numbat evidence enrichment', 'Installed-agent metadata and entropy observations without raw evidence export.'],
]

export function GeneralSettings({ policies, presidioSettings, guardrailSettings, browserSensorSettings, urlVerdictSettings, endpoints, onUpdate, onUpdatePresidio, onUpdateGuardrail, onUpdateBrowserSensor, onUpdateUrlVerdict }: {
  policies: Policy[]; presidioSettings: PresidioSettings; guardrailSettings: GuardrailSettings
  browserSensorSettings: BrowserSensorSettingsDto
  urlVerdictSettings: UrlVerdictSettingsDto
  endpoints: Endpoint[]
  onUpdate: (id: string, patch: Partial<Pick<Policy, 'enabled' | 'action'>>) => void
  onUpdatePresidio: (patch: Partial<Pick<PresidioSettings, 'contextual_mode' | 'person_mode' | 'minimum_score' | 'entities'>>) => Promise<void>
  onUpdateGuardrail: (patch: Partial<GuardrailModelConfig>) => Promise<void>
  onUpdateBrowserSensor: (patch: BrowserSensorSettingsUpdate) => Promise<void>
  onUpdateUrlVerdict: (patch: Partial<Pick<UrlVerdictSettingsDto, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale'>>) => Promise<void>
}) {
  return <div className="space-y-5">
    <div className="rounded-xl border border-teal-300/20 bg-teal-300/[0.04] p-5"><div className="flex items-start gap-3"><Database className="mt-1 shrink-0 text-teal-300" size={21}/><div><h2 className="text-sm font-semibold text-slate-100">General detection settings</h2><p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">Configure the AI Guardrail and Microsoft Presidio detection engines, browser inspection failure behavior, and core endpoint detection policies.</p></div></div></div>
    <GuardrailModelSettings key="general-guardrail-model-settings" settings={guardrailSettings} onUpdate={onUpdateGuardrail}/>
    <PresidioAdvancedSettings key="general-presidio-advanced-settings" settings={presidioSettings} onUpdate={onUpdatePresidio}/>
    <Panel title="Inspection sensors" detail="Collection paths and the controls available for each endpoint channel"><div className="grid gap-4 p-5 md:grid-cols-2">{sensors.map(([name, detail]) => <article key={name} className="rounded-lg border border-slate-800 bg-[#0d1b25] p-4"><div className="flex items-center gap-2"><span className="size-2 rounded-full bg-teal-300"/><h3 className="text-sm font-medium text-slate-100">{name}</h3></div><p className="mt-3 text-xs leading-5 text-slate-400">{detail}</p></article>)}</div></Panel>
    <BrowserSensorSettings settings={browserSensorSettings} endpoints={endpoints} onUpdate={onUpdateBrowserSensor}/>
    <UrlVerdictSettings settings={urlVerdictSettings} onUpdate={onUpdateUrlVerdict}/>
    <ReviewedUrlClassifications/>
    <AiTrainingFeedback/>
    <Panel title="Core detection policies" detail="Gateway, AI guardrail, MCP, redaction, and discovery controls"><div className="divide-y divide-slate-800">{policies.map((policy) => <div key={policy.id} className="grid gap-4 p-5 lg:grid-cols-[minmax(0,1fr)_170px_150px] lg:items-center">
      <div><div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-medium text-slate-100">{policy.name}</h3><span className="rounded bg-slate-800 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-400">{policy.category}</span></div><p className="mt-2 text-sm leading-6 text-slate-400">{policy.description}</p><p className="mt-1 text-xs text-slate-500">Scope: {policy.scope}</p></div>
      <label className="flex min-h-11 items-center justify-between gap-3 text-sm text-slate-300 lg:justify-center"><span>Enforcement</span><button role="switch" aria-checked={policy.enabled} aria-label={`${policy.name} enabled`} onClick={() => onUpdate(policy.id, { enabled: !policy.enabled })} className={`relative h-7 w-12 rounded-full transition ${policy.enabled ? 'bg-teal-300' : 'bg-slate-700'}`}><span className={`absolute top-1 size-5 rounded-full bg-[#071018] transition-transform ${policy.enabled ? 'translate-x-6' : 'translate-x-1'}`}/></button></label>
      <select aria-label={`${policy.name} action`} disabled={!policy.enabled} value={policy.action} onChange={(event) => onUpdate(policy.id, { action: event.target.value })} className="min-h-11 rounded-lg border border-slate-600 bg-[#0e1d28] px-3 text-sm capitalize text-slate-200 disabled:cursor-not-allowed disabled:opacity-40"><option value="block">Block</option><option value="redact">Redact</option><option value="observe">Observe</option></select>
    </div>)}</div></Panel>
  </div>
}
