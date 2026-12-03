import { useEffect, useMemo, useState } from 'react'
import { ChevronDown, Search, Settings2 } from 'lucide-react'
import { api } from './api'
import { Panel } from './components/UI'
import type { PresidioEntityConfig, PresidioMode, PresidioSettings } from './types'

type SettingsPatch = Partial<Pick<PresidioSettings, 'contextual_mode' | 'person_mode' | 'minimum_score' | 'entities'>>
type CatalogEntity = { name: string; label: string; default_mode: 'balanced' | 'strict' }

export function PresidioAdvancedSettings({ settings, onUpdate }: { settings: PresidioSettings; onUpdate: (patch: SettingsPatch) => Promise<void> }) {
  const [expanded, setExpanded] = useState(false)
  const [contextualMode, setContextualMode] = useState<PresidioMode>(settings.contextual_mode)
  const [personMode, setPersonMode] = useState<PresidioMode>(settings.person_mode)
  const [minimumScore, setMinimumScore] = useState(settings.minimum_score)
  const [overrides, setOverrides] = useState<Record<string, PresidioEntityConfig>>({ ...(settings.entities || {}) })
  const [catalog, setCatalog] = useState<CatalogEntity[]>([])
  const [catalogError, setCatalogError] = useState('')
  const [query, setQuery] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [applied, setApplied] = useState('')

  useEffect(() => {
    let active = true
    const load = async () => {
      try { if (active) setCatalog(await api.presidioCatalog()) }
      catch (cause) { if (active) setCatalogError(cause instanceof Error ? cause.message : 'Unable to load the Presidio entity catalogue') }
    }
    void load()
    return () => { active = false }
  }, [])

  const visibleEntities = useMemo(() => {
    const normalized = query.trim().toLowerCase()
    return normalized ? catalog.filter((entity) => `${entity.name} ${entity.label}`.toLowerCase().includes(normalized)) : catalog
  }, [catalog, query])

  const apply = async (patch: SettingsPatch) => {
    setSaving(true); setError(''); setApplied('')
    try {
      await onUpdate(patch)
      setApplied('Settings applied to the central AI Firewall and persisted.')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to apply Presidio settings') }
    finally { setSaving(false) }
  }

  const current = (entity: CatalogEntity): Required<PresidioEntityConfig> => ({
    mode: overrides[entity.name]?.mode || entity.default_mode,
    minimum_score: overrides[entity.name]?.minimum_score ?? minimumScore,
  })
  const updateEntity = (name: string, field: 'mode' | 'minimum_score', value: PresidioMode | number) => {
    setOverrides((currentOverrides) => ({ ...currentOverrides, [name]: { ...currentOverrides[name], [field]: value } }))
  }

  return <Panel title="Presidio advanced settings" detail="Configure global defaults and per-entity overrides" action={<button type="button" aria-expanded={expanded} aria-controls="presidio-advanced-form" onClick={() => setExpanded((value) => !value)} className="flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 hover:border-teal-300/50"><Settings2 size={15}/>{expanded ? 'Hide settings' : 'Configure'}<ChevronDown size={14} className={`transition-transform ${expanded ? 'rotate-180' : ''}`}/></button>}>
    {expanded && <form id="presidio-advanced-form" onSubmit={(event) => { event.preventDefault(); void apply({ contextual_mode: contextualMode, person_mode: personMode, minimum_score: minimumScore, entities: overrides }) }} className="space-y-5 p-5">
      <div className="grid gap-5 lg:grid-cols-2">
        <label className="block text-sm font-medium text-slate-300">Default date and location entities
          <select value={contextualMode} onChange={(event) => setContextualMode(event.target.value as PresidioMode)} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200">
            <option value="balanced">Balanced — low-severity metadata, no redaction</option>
            <option value="strict">Strict — high severity with redaction</option>
            <option value="suppress">Suppress — discard these findings</option>
          </select>
          <span className="mt-2 block text-xs leading-5 text-slate-500">Default for DATE_TIME and LOCATION unless overridden below.</span>
        </label>
        <label className="block text-sm font-medium text-slate-300">Default person entities
          <select value={personMode} onChange={(event) => setPersonMode(event.target.value as PresidioMode)} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200">
            <option value="balanced">Balanced — medium severity, no redaction</option>
            <option value="strict">Strict — high severity with redaction</option>
            <option value="suppress">Suppress — discard person findings</option>
          </select>
          <span className="mt-2 block text-xs leading-5 text-slate-500">Default for PERSON unless an entity-specific override is configured.</span>
        </label>
      </div>
      <label className="block max-w-md text-sm font-medium text-slate-300">Default minimum confidence for all entities
        <input type="number" min={0} max={1} step={0.05} required value={minimumScore} onChange={(event) => setMinimumScore(Number(event.target.value))} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200" aria-describedby="presidio-confidence-help"/>
        <span id="presidio-confidence-help" className="mt-2 block text-xs leading-5 text-slate-500">Used when an entity has no individual confidence override. Use 0 to accept every Presidio result.</span>
      </label>

      <section className="rounded-lg border border-slate-700/60" aria-labelledby="entity-overrides-title">
        <header className="flex flex-col gap-3 border-b border-slate-700/50 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div><h3 id="entity-overrides-title" className="text-sm font-semibold text-slate-100">Per-entity overrides</h3><p className="mt-1 text-xs leading-5 text-slate-500">{catalog.length ? `${catalog.length} supported and custom entities. Unmodified entities inherit the defaults above.` : 'Load the entity catalogue to configure individual behavior.'}</p></div>
          <label className="relative block sm:w-80"><Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"/><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search entities…" aria-label="Search Presidio entities" className="min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] pl-9 pr-3 text-sm text-slate-200 placeholder:text-slate-500"/></label>
        </header>
        {catalogError ? <div role="alert" className="p-4 text-sm text-red-200">{catalogError}</div> : <div className="max-h-[480px] overflow-y-auto">
          <table className="w-full text-left text-sm"><thead className="sticky top-0 bg-[#0e1d28] text-[11px] uppercase tracking-wider text-slate-500"><tr><th className="px-4 py-3 font-medium">Entity</th><th className="px-3 py-3 font-medium">Mode</th><th className="px-3 py-3 font-medium">Minimum confidence</th></tr></thead>
            <tbody>{visibleEntities.map((entity) => <tr key={entity.name} className="border-t border-slate-800/60"><td className="px-4 py-3"><div className="font-medium text-slate-200">{entity.label}</div><div className="mt-1 font-mono text-[11px] text-slate-500">{entity.name}</div></td>
              <td className="px-3 py-3"><select aria-label={`${entity.label} mode`} value={current(entity).mode} onChange={(event) => updateEntity(entity.name, 'mode', event.target.value as PresidioMode)} className="min-h-10 w-full min-w-40 rounded-lg border border-slate-700 bg-[#0e1d28] px-2 text-xs text-slate-200"><option value="balanced">Balanced</option><option value="strict">Strict</option><option value="suppress">Suppress</option></select></td>
              <td className="px-3 py-3"><input type="number" min={0} max={1} step={0.05} required aria-label={`${entity.label} minimum confidence`} value={current(entity).minimum_score} onChange={(event) => updateEntity(entity.name, 'minimum_score', Number(event.target.value))} className="min-h-10 w-28 rounded-lg border border-slate-700 bg-[#0e1d28] px-2 text-xs text-slate-200"/></td>
            </tr>)}</tbody>
          </table>
          {!visibleEntities.length && <div className="p-6 text-center text-sm text-slate-400">{catalog.length ? 'No entities match this search.' : 'Loading entities…'}</div>}
        </div>}
      </section>

      <div className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-4 text-xs leading-5 text-slate-400">Direct identifiers default to Strict. Balanced records low/medium contextual metadata without redaction; Strict applies high severity and redaction; Suppress discards the finding. Entity-specific settings always take precedence over global defaults.</div>
      {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
      {applied && <div role="status" className="rounded-lg border border-teal-300/25 bg-teal-300/10 p-3 text-sm text-teal-200">{applied}</div>}
      <div className="flex flex-wrap items-center gap-3">
        <button type="submit" disabled={saving} className="min-h-11 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:cursor-not-allowed disabled:opacity-40">{saving ? 'Applying…' : 'Apply settings'}</button>
        <button type="button" disabled={saving} onClick={() => { setContextualMode('balanced'); setPersonMode('balanced'); setMinimumScore(0); setOverrides({}); void apply({ contextual_mode: 'balanced', person_mode: 'balanced', minimum_score: 0, entities: {} }) }} className="min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300 hover:border-teal-300/50 disabled:opacity-40">Restore balanced defaults</button>
        {settings.updated_at && <span className="text-xs text-slate-500">Last applied {new Date(settings.updated_at).toLocaleString()}</span>}
      </div>
    </form>}
  </Panel>
}
