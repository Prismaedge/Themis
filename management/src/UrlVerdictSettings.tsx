import { useEffect, useState } from 'react'
import { RefreshCw, Save, Server, ShieldCheck } from 'lucide-react'
import { api } from './api'
import type { UrlVerdictFeedConfig, UrlVerdictProviderConfig, UrlVerdictSettings as SettingsDto, UrlVerdictSourceStatus } from './types'

type FeedKey = 'ut1' | 'phishing_domains' | 'phishing_links'

function FeedEditor({ name, title, value, checksum, onChange }: { name: string; title: string; value: UrlVerdictFeedConfig; checksum: boolean; onChange: (value: UrlVerdictFeedConfig) => void }) {
  const inputClass = 'mt-2 min-h-10 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs text-slate-200'
  return <fieldset id={`feed-${name}`} className="space-y-3 rounded-lg border border-slate-800 p-4"><legend className="px-1 text-xs font-semibold text-slate-200">{title}</legend>
    <label className="flex min-h-8 items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={value.enabled} onChange={(event) => onChange({ ...value, enabled: event.target.checked })} className="size-4 accent-teal-300"/>Enabled for scheduled updates</label>
    <label className="block text-xs text-slate-400">Feed URL<input type="url" aria-label={`${title} feed URL`} value={value.url} onChange={(event) => onChange({ ...value, url: event.target.value })} className={inputClass}/></label>
    {checksum && <label className="block text-xs text-slate-400">SHA-256 checksum URL<input type="url" aria-label={`${title} checksum URL`} value={value.checksum_url || ''} onChange={(event) => onChange({ ...value, checksum_url: event.target.value })} className={inputClass}/></label>}
    <label className="block text-xs text-slate-400">Update interval (hours)<input type="number" min={1} max={720} step={1} aria-label={`${title} update interval`} value={value.interval_hours} onChange={(event) => onChange({ ...value, interval_hours: Number(event.target.value) })} className={inputClass}/></label>
    <p className="text-[11px] leading-4 text-slate-500">{checksum ? 'Downloads must match the fetched or pinned SHA-256 before transactional import.' : 'UT1 archive members are streamed and never extracted by untrusted path.'}</p>
  </fieldset>
}

export function UrlVerdictSettings({ settings, onUpdate }: { settings: SettingsDto; onUpdate: (patch: Partial<Pick<SettingsDto, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale' | 'evidence_max_html_bytes'>>) => Promise<void> }) {
  const [relay, setRelay] = useState(settings.relay_enabled)
  const [providerURL, setProviderURL] = useState(settings.provider_url)
  const [cacheDays, setCacheDays] = useState(settings.cache_days)
  const [allowStale, setAllowStale] = useState(settings.allow_stale)
  const [evidenceMaxHTMLBytes, setEvidenceMaxHTMLBytes] = useState(settings.evidence_max_html_bytes)
  const [config, setConfig] = useState<UrlVerdictProviderConfig | null>(null)
  const [sources, setSources] = useState<UrlVerdictSourceStatus[]>([])
  const [pending, setPending] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const inputClass = 'mt-2 min-h-10 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-xs text-slate-200'

  const loadProvider = async () => {
    setPending('load'); setError(''); setNotice('')
    try {
      const current = await api.urlVerdictProviderConfig()
      const status = await api.urlVerdictProviderStatus()
      setConfig(current); setSources(status.sources)
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Provider configuration could not be loaded') }
    finally { setPending('') }
  }
  useEffect(() => { void loadProvider() }, [])
  useEffect(() => { setEvidenceMaxHTMLBytes(settings.evidence_max_html_bytes) }, [settings.evidence_max_html_bytes])

  const saveSettings = async () => {
    setPending('settings'); setError(''); setNotice('')
    try { await onUpdate({ relay_enabled: relay, provider_url: providerURL, cache_days: cacheDays, allow_stale: allowStale, evidence_max_html_bytes: evidenceMaxHTMLBytes }); setNotice('Relay, endpoint cache, and AI evidence settings saved and signed for rollout.') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Settings update failed') }
    finally { setPending('') }
  }
  const saveConfig = async () => {
    if (!config) return
    setPending('config'); setError(''); setNotice('')
    try { const updated = await api.updateUrlVerdictProviderConfig(config); setConfig(updated); setNotice('Central feed configuration applied. The service will use it on its next controller check.') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Provider configuration update failed') }
    finally { setPending('') }
  }
  const updateFeed = (key: FeedKey, value: UrlVerdictFeedConfig) => { if (config) setConfig({ ...config, [key]: value }) }

  return <section aria-label="Central URL category and reputation settings" className="space-y-5 rounded-xl border border-slate-800 p-5">
    <div className="flex items-start gap-3"><Server className="mt-1 shrink-0 text-teal-300" size={20}/><div><h3 className="text-sm font-semibold text-slate-100">Central URL category and reputation</h3><p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">Management relays host-only lookups over the existing endpoint SIC channel. The category database remains on the central verdict service; endpoints cache only destinations they actually looked up.</p></div></div>
    {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
    {notice && <div role="status" className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-3 text-sm text-teal-200">{notice}</div>}
    <div className="grid gap-4 md:grid-cols-2">
      <label className="block text-xs font-medium text-slate-400">Central provider URL<input type="url" value={providerURL} onChange={(event) => setProviderURL(event.target.value)} className={inputClass}/></label>
      <label className="block text-xs font-medium text-slate-400">Endpoint cache retention (days)<input type="number" min={1} max={30} step={1} value={cacheDays} onChange={(event) => setCacheDays(Number(event.target.value))} className={inputClass}/><span className="mt-1 block text-[11px] text-slate-500">1–30 days. Fresh provider expiry still controls normal reuse.</span></label>
      <label className="block text-xs font-medium text-slate-400">AI evidence HTML limit<select aria-label="AI evidence HTML limit" value={evidenceMaxHTMLBytes} onChange={(event) => setEvidenceMaxHTMLBytes(Number(event.target.value))} className={inputClass}><option value={1048576}>1 MiB (default)</option><option value={2097152}>2 MiB</option></select><span className="mt-1 block text-[11px] text-slate-500">Applies to subsequent evidence requests and audited retries. Extracted text is capped at 2 KiB to preserve model-context headroom.</span></label>
    </div>
    <div className="space-y-3">
      <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-200"><input type="checkbox" checked={relay} onChange={(event) => setRelay(event.target.checked)} className="mt-1 size-4 accent-teal-300"/><span><span className="block font-medium">Enable centralized lookups through Management SIC</span><span className="mt-1 block text-xs text-slate-500">Requires the provider URL and a dedicated provider token configured in Management’s environment.</span></span></label>
      <label className="flex cursor-pointer items-start gap-3 text-sm text-slate-200"><input type="checkbox" checked={allowStale} onChange={(event) => setAllowStale(event.target.checked)} className="mt-1 size-4 accent-teal-300"/><span><span className="block font-medium">Allow stale cached verdicts on provider failure</span><span className="mt-1 block text-xs text-slate-500">Expired verdicts are used only as a failure fallback within the configured retention period and are marked stale.</span></span></label>
    </div>
    <button type="button" disabled={pending !== ''} onClick={() => void saveSettings()} className="flex min-h-10 items-center gap-2 rounded-lg bg-teal-300 px-4 text-xs font-semibold text-[#082023] disabled:opacity-40"><Save size={14}/>{pending === 'settings' ? 'Saving…' : 'Save relay, cache and evidence settings'}</button>

    <div className="space-y-4 border-t border-slate-800 pt-5">
      <div className="flex flex-wrap items-center justify-between gap-3"><div><h4 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><ShieldCheck size={16} className="text-teal-300"/>UT1 and Phishing.Database sources</h4><p className="mt-1 text-xs text-slate-500">These settings are read from and written to the central service. No unseen configuration is replaced with console defaults.</p></div><button type="button" disabled={pending !== ''} onClick={() => void loadProvider()} className="flex min-h-9 items-center gap-2 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 disabled:opacity-40"><RefreshCw size={14}/>{pending === 'load' ? 'Loading…' : 'Reload provider state'}</button></div>
      {config && <>
        <label className="flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3 text-xs text-amber-100"><input type="checkbox" checked={config.update_enabled} onChange={(event) => setConfig({ ...config, update_enabled: event.target.checked })} className="size-4 accent-teal-300"/>Enable scheduled feed updates. This is separate from relay enablement.</label>
        <div className="grid gap-4 xl:grid-cols-3">
          <FeedEditor name="ut1" title="UT1 categories" value={config.ut1} checksum={false} onChange={(value) => updateFeed('ut1', value)}/>
          <FeedEditor name="phishing-domains" title="Phishing domains" value={config.phishing_domains} checksum onChange={(value) => updateFeed('phishing_domains', value)}/>
          <FeedEditor name="phishing-links" title="Phishing links" value={config.phishing_links} checksum onChange={(value) => updateFeed('phishing_links', value)}/>
        </div>
        <button type="button" disabled={pending !== ''} onClick={() => void saveConfig()} className="flex min-h-10 items-center gap-2 rounded-lg bg-teal-300 px-4 text-xs font-semibold text-[#082023] disabled:opacity-40"><Save size={14}/>{pending === 'config' ? 'Applying…' : 'Apply central feed configuration'}</button>
      </>}
      {!config && !error && <p className="text-xs text-slate-500">Loading the central provider configuration…</p>}
      <div className="space-y-2"><h4 className="text-xs font-semibold text-slate-300">Imported source status</h4>{sources.map((source) => <article key={source.name} className="grid gap-2 rounded-lg border border-slate-800 p-3 text-xs md:grid-cols-[1fr_1fr_120px_180px]"><div><div className="font-medium text-slate-200">{source.name}</div><div className="mt-1 break-all text-slate-500">{source.license}</div></div><div className="break-all text-slate-400">Version: {source.version}</div><div className="text-slate-400">{source.entry_count.toLocaleString()} entries</div><div className="text-slate-400">{source.updated_at ? new Date(source.updated_at).toLocaleString() : 'Never'}</div></article>)}{config && !sources.length && <p className="text-xs text-slate-500">No imported source status has been reported yet.</p>}</div>
    </div>
  </section>
}
