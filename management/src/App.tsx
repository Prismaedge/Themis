import { useCallback, useEffect, useState } from 'react'
import { Activity, AppWindow, BellRing, Boxes, Cable, ChevronDown, ChevronRight, Database, Download, Eye, FileStack, Globe2, History, LayoutDashboard, LoaderCircle, LockKeyhole, Menu, Puzzle, RefreshCw, ScrollText, Search, Server, Settings2, ShieldAlert, ShieldCheck, SlidersHorizontal, Sparkles, UsersRound, X } from 'lucide-react'
import { api } from './api'
import { eventDetailModel } from './eventAvailability'
import { Brand } from './components/Brand'
import { Drawer, VerdictBadge } from './components/UI'
import type { ThemisEvent, Bootstrap, Endpoint, GuardrailModelConfig, Incident, Policy, PresidioSettings, SessionReference, View, BrowserSensorSettingsUpdate, UrlVerdictSettings as UrlVerdictSettingsDto } from './types'
import { ConnectionProfiles, Endpoints, Incidents, Integrations, Overview, ShadowAI } from './views'
import { GeneralSettings } from './Settings'
import { IdentityAccessView } from './IdentityAccess'
import { ExtensionGovernanceView } from './ExtensionGovernance'
import { Sessions } from './Sessions'
import { WebSecurityConsole } from './WebSecurityConsole'
import type { BrowserSection } from './WebSecurityConsole'
import { BehaviorExplorer } from './Behavior'
import { ThemeSwitcher } from './ThemeSwitcher'
import { AIUrlReview } from './AIUrlReview'
import { useThemisTheme } from './useThemisTheme'

type NavItem = { id: View; label: string; icon: typeof LayoutDashboard }
type GroupName = 'Policy' | 'Objects' | 'Settings'

const primaryNavigation: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
]
const eventNavigation: NavItem = { id: 'browser-events', label: 'Events', icon: ScrollText }
const policyNavigation: NavItem[] = [
  { id: 'browser-access', label: 'Access Control', icon: Globe2 },
  { id: 'browser-browsing', label: 'Secure Browsing', icon: ShieldCheck },
  { id: 'browser-dlp', label: 'Data Loss Prevention', icon: LockKeyhole },
]
const objectNavigation: NavItem[] = [
  { id: 'browser-internal-assets', label: 'Internal Assets', icon: Boxes },
  { id: 'browser-file-profiles', label: 'File Profiles', icon: FileStack },
  { id: 'browser-data-types', label: 'Data Types', icon: Database },
]
const settingsNavigation: NavItem[] = [
  { id: 'settings-general', label: 'General', icon: SlidersHorizontal },
  { id: 'settings-applications', label: 'Managed applications', icon: AppWindow },
  { id: 'settings-identity', label: 'Identity & Access', icon: UsersRound },
]
const extensionNavigation: NavItem = { id: 'extensions', label: 'Extensions', icon: Puzzle }
const aiUrlReviewNavigation: NavItem = { id: 'ai-url-review', label: 'AI URL Review', icon: Sparkles }
const fleetNavigation: NavItem[] = [
  { id: 'endpoints', label: 'Endpoints', icon: Server },
  { id: 'sessions', label: 'Sessions', icon: History },
  { id: 'shadow-ai', label: 'Shadow AI', icon: Eye },
  { id: 'behavior', label: 'Behavior', icon: UsersRound },
  { id: 'integrations', label: 'Integrations', icon: Cable },
]

const browserSections: Partial<Record<View, BrowserSection>> = {
  'browser-access': 'access', 'browser-browsing': 'browsing', 'browser-dlp': 'dlp', 'browser-events': 'events',
  'browser-internal-assets': 'internal-assets', 'browser-file-profiles': 'file-profiles', 'browser-data-types': 'data-types',
}

const viewCopy: Record<View, { title: string; subtitle: string }> = {
  overview: { title: 'Security overview', subtitle: 'AI traffic, exposure, and enforcement across your Windows fleet' },
  incidents: { title: 'Incidents', subtitle: 'Investigate and resolve endpoint security decisions' },
  'settings-general': { title: 'General Settings', subtitle: 'Detection engines, inspection sensors, and core detection policies' },
  'settings-applications': { title: 'Managed applications', subtitle: 'Gemini, Copilot, and other GenAI application connection profiles' },
  'settings-identity': { title: 'Identity & Access', subtitle: 'Directory users, groups, and managed application identity scope' },
  extensions: { title: 'Extensions', subtitle: 'Browser Sensor package health and locally enforced Allow/Disable rules' },
  'browser-access': { title: 'Access Control', subtitle: 'Ordered destination rules, internal assets, file profiles, and controlled exceptions' },
  'browser-browsing': { title: 'Secure Browsing', subtitle: 'Password-reuse and verified-phishing policies with explicit sensor boundaries' },
  'browser-dlp': { title: 'Data Loss Prevention', subtitle: 'GenAI and Browse rules for prompts, uploads, and downloads' },
  'browser-events': { title: 'Browser Security Events', subtitle: 'Filter and export privacy-safe access, browsing, and DLP evidence' },
  'browser-internal-assets': { title: 'Internal Assets', subtitle: 'Reusable domains, URLs, and IP entries for signed browser policies' },
  'browser-file-profiles': { title: 'File Profiles', subtitle: 'Reusable endpoint-supported file-extension handling' },
  'browser-data-types': { title: 'Data Types Manager', subtitle: 'Built-in detectors and custom groups of existing detector categories' },
  'ai-url-review': { title: 'AI URL Review', subtitle: 'Track verified-unknown candidates, static evidence, model suggestions, and governed publication' },
  endpoints: { title: 'Endpoints', subtitle: 'Windows 11 coverage and agent health' },
  sessions: { title: 'Sessions', subtitle: 'Decoded AI request/response timelines, security findings, and attribution' },
  'shadow-ai': { title: 'Shadow AI discovery', subtitle: 'Unapproved AI providers and MCP services across your fleet' },
  behavior: { title: 'Behavior', subtitle: 'Trace observed purpose, sensitive-data classifications, and destinations across redacted AI sessions' },
  integrations: { title: 'Security integrations', subtitle: 'Pipelock, AI Firewall, Guardrail, and Presidio' },
}

export default function App() {
  const [data, setData] = useState<Bootstrap>()
  const [activeView, setActiveView] = useState<View>('overview')
  const [query, setQuery] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)
  const [refreshRevision, setRefreshRevision] = useState(0)
  const [selectedEvent, setSelectedEvent] = useState<ThemisEvent>()
  const [selectedIncident, setSelectedIncident] = useState<Incident>()
  const [sessionRequest, setSessionRequest] = useState<{ reference: SessionReference; nonce: number }>()
  const [mobileNav, setMobileNav] = useState(false)
  const [openGroups, setOpenGroups] = useState<Record<GroupName, boolean>>({ Policy: true, Objects: true, Settings: true })
  const { preference, changePreference } = useThemisTheme()

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      setData(await api.bootstrap())
      setRefreshRevision((value) => value + 1)
      setError('')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Unable to connect to Themis Management')
    } finally { setLoading(false) }
  }, [])

  useEffect(() => { void refresh() }, [refresh])
  useEffect(() => {
    const listener = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { setSelectedEvent(undefined); setSelectedIncident(undefined); setMobileNav(false) }
    }
    window.addEventListener('keydown', listener)
    return () => window.removeEventListener('keydown', listener)
  }, [])

  const updatePolicy = async (id: string, patch: Partial<Pick<Policy, 'enabled' | 'action'>>) => {
    try {
      await api.updatePolicy(id, patch)
      await refresh(true)
      setNotice('Policy updated and persisted')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Policy update failed') }
  }
  const updateProfile = async (id: string, patch: Parameters<typeof api.updateConnectionProfile>[1]) => {
    try {
      await api.updateConnectionProfile(id, patch)
      await refresh(true)
      setNotice('Connection profile updated and signed for rollout')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Connection profile update failed') }
  }
  const updatePresidio = async (patch: Partial<Pick<PresidioSettings, 'contextual_mode' | 'person_mode' | 'minimum_score' | 'entities'>>) => {
    try {
      await api.updatePresidioSettings(patch)
      await refresh(true)
      setNotice('Presidio settings applied to the central AI Firewall')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Presidio settings update failed') }
  }
  const updateGuardrail = async (patch: Partial<GuardrailModelConfig>) => {
    try {
      await api.updateGuardrailSettings(patch)
      await refresh(true)
      setNotice('Guardrail model settings applied and persisted')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Guardrail model settings update failed') }
  }
  const updateBrowserSensor = async (patch: BrowserSensorSettingsUpdate) => {
    try {
      await api.updateBrowserSensorSettings(patch)
      await refresh(true)
      setNotice('Browser inspection failure mode applied and persisted')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Browser inspection setting update failed') }
  }
  const updateUrlVerdict = async (patch: Partial<Pick<UrlVerdictSettingsDto, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale' | 'evidence_max_html_bytes'>>) => {
    try {
      await api.updateUrlVerdictSettings(patch)
      await refresh(true)
      setNotice('Central URL verdict settings applied and signed for rollout')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'URL verdict settings update failed'); throw cause }
  }
  const updateChannelPolicy = async (id: string, patch: Parameters<typeof api.updateChannelPolicy>[1]) => {
    try {
      await api.updateChannelPolicy(id, patch)
      await refresh(true)
      setNotice('Channel policy updated and signed for rollout')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Channel policy update failed')
      throw cause
    }
  }
  const createChannelPolicy = async (input: Parameters<typeof api.createChannelPolicy>[0]) => {
    try {
      await api.createChannelPolicy(input)
      await refresh(true)
      setNotice('Browser rule created and signed for rollout')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Browser rule creation failed')
      throw cause
    }
  }
  const cloneChannelPolicy = async (id: string, position: 'above' | 'below') => {
    try { await api.cloneChannelPolicy(id, position); await refresh(true); setNotice('Browser rule cloned') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Rule clone failed'); throw cause }
  }
  const moveChannelPolicy = async (id: string, direction: 'up' | 'down', targetID = '') => {
    try { await api.moveChannelPolicy(id, direction, targetID); await refresh(true); setNotice('Browser rule priority updated') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Rule priority update failed'); throw cause }
  }
  const deleteChannelPolicy = async (id: string) => {
    try { await api.deleteChannelPolicy(id); await refresh(true); setNotice('Custom browser rule deleted') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Rule deletion failed'); throw cause }
  }
  const saveBrowserObject = async (kind: Parameters<typeof api.saveBrowserObject>[0], input: Parameters<typeof api.saveBrowserObject>[1], id = '') => {
    try { await api.saveBrowserObject(kind, input, id); await refresh(true); setNotice(id ? 'Browser object updated' : 'Browser object created') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Browser object save failed'); throw cause }
  }
  const deleteBrowserObject = async (kind: Parameters<typeof api.deleteBrowserObject>[0], id: string) => {
    try { await api.deleteBrowserObject(kind, id); await refresh(true); setNotice('Browser object deleted') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Browser object deletion failed'); throw cause }
  }
  const saveIdentityObject = async (kind: Parameters<typeof api.saveIdentityObject>[0], input: Parameters<typeof api.saveIdentityObject>[1], id = '') => {
    try { await api.saveIdentityObject(kind, input, id); await refresh(true); setNotice(id ? 'Identity object updated' : 'Identity object created') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Identity object save failed'); throw cause }
  }
  const deleteIdentityObject = async (kind: Parameters<typeof api.deleteIdentityObject>[0], id: string) => {
    try { await api.deleteIdentityObject(kind, id); await refresh(true); setNotice('Identity object deleted') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Identity object deletion failed'); throw cause }
  }
  const saveManagedApplicationConfig = async (id: string, identifiers: string[]) => {
    try { await api.saveManagedApplicationConfig(id, identifiers); await refresh(true); setNotice('Managed application identifiers updated') }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Managed application config update failed'); throw cause }
  }
  const resolveIncident = async (id: string) => {
    try {
      await api.resolveIncident(id)
      setSelectedIncident(undefined)
      await refresh(true)
      setNotice('Incident resolved')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Incident update failed') }
  }
  const navigate = (view: View) => { window.scrollTo(0, 0); setActiveView(view); setMobileNav(false); setQuery('') }
  const investigateSession = (reference: SessionReference) => {
    window.scrollTo(0, 0)
    setQuery('')
    setSessionRequest({ reference, nonce: Date.now() })
    setActiveView('sessions')
  }
  const browserSection = browserSections[activeView]
  const renderNavItem = ({ id, label, icon: Icon }: NavItem) => <button key={id} onClick={() => navigate(id)} className={`flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-sm transition ${activeView === id ? 'bg-teal-300/10 font-medium text-teal-200' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'}`}><Icon size={18} strokeWidth={1.8}/><span>{label}</span>{id === 'incidents' && data && data.metrics.open_incidents > 0 && <span className="ml-auto rounded-full bg-red-400/15 px-2 py-0.5 text-[10px] text-red-300">{data.metrics.open_incidents}</span>}</button>
  const renderNavGroup = (name: GroupName, Icon: typeof LayoutDashboard, items: NavItem[]) => {
    const open = openGroups[name]
    const active = items.some((item) => item.id === activeView)
    return <div key={name}><button type="button" aria-expanded={open} aria-controls={`navigation-${name.toLowerCase()}`} onClick={() => setOpenGroups((current) => ({ ...current, [name]: !current[name] }))} className={`flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-sm transition ${active ? 'text-teal-200' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'}`}><Icon size={18}/>{open ? <ChevronDown size={14}/> : <ChevronRight size={14}/>}<span>{name}</span></button>{open && <div id={`navigation-${name.toLowerCase()}`} className="ml-4 space-y-1 border-l border-slate-800 pl-2">{items.map(renderNavItem)}</div>}</div>
  }

  return <div className="min-h-[100dvh] bg-[#071018] text-slate-200">
    <aside className={`fixed inset-y-0 left-0 z-30 flex w-60 flex-col border-r border-slate-800/80 bg-[#09141d] transition-transform md:translate-x-0 ${mobileNav ? 'translate-x-0' : '-translate-x-full'}`}>
      <div className="brand-band flex h-16 items-center justify-between border-b border-slate-800/70 px-5"><Brand/><button className="grid size-11 place-items-center text-slate-400 md:hidden" onClick={() => setMobileNav(false)} aria-label="Close navigation"><X size={20}/></button></div>
      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-5" aria-label="Main navigation">{primaryNavigation.map(renderNavItem)}<div className="px-3 pb-2 pt-4 text-[10px] font-semibold uppercase tracking-wider text-slate-600">AI Security</div>{renderNavItem(eventNavigation)}{renderNavGroup('Policy', ShieldCheck, policyNavigation)}{renderNavGroup('Objects', Boxes, objectNavigation)}{renderNavItem(extensionNavigation)}{renderNavItem(aiUrlReviewNavigation)}{renderNavGroup('Settings', Settings2, settingsNavigation)}{fleetNavigation.map(renderNavItem)}</nav>
      <ThemeSwitcher preference={preference} onChange={changePreference} />
      <div className="m-4 rounded-lg border border-slate-800 bg-[#0c1923] p-4"><div className="flex items-center gap-2 text-xs font-medium text-slate-300"><Activity size={15} className="text-teal-300"/>Local control plane</div><p className="mt-2 text-[11px] leading-5 text-slate-500">Management data persists on this machine. No public deployment configured.</p></div>
    </aside>
    {mobileNav && <button className="fixed inset-0 z-20 bg-black/60 md:hidden" onClick={() => setMobileNav(false)} aria-label="Close navigation overlay"/>}

    <div className="md:pl-60">
      <header className="sticky top-0 z-10 flex h-16 items-center gap-3 border-b border-slate-800/70 bg-[#071018]/95 px-4 backdrop-blur md:px-7">
        <button className="grid size-11 shrink-0 place-items-center rounded-lg text-slate-400 hover:bg-slate-800 md:hidden" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu size={21}/></button>
        <div className="relative min-w-0 flex-1 md:max-w-md"><Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" size={17}/><input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search events, providers, endpoints…" aria-label="Search Themis data" className="min-h-11 w-full rounded-lg border border-slate-700/70 bg-[#0b1721] pl-10 pr-4 text-sm text-slate-200 placeholder:text-slate-600 focus:border-teal-300/50"/></div>
        <a href="/downloads/Themis-Endpoint-Agent-0.1.22-Windows-x64.exe" download className="flex min-h-11 shrink-0 items-center gap-2 rounded-lg border border-teal-300/35 px-3 text-sm font-medium text-teal-200 transition hover:border-teal-300/60 hover:bg-teal-300/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300" title="Download the signed Windows 11 endpoint installer"><Download size={17}/><span className="hidden lg:inline">Endpoint package</span><span className="sr-only lg:hidden">Download endpoint package</span></a>
        <button onClick={() => void refresh()} className="grid size-11 shrink-0 place-items-center rounded-lg border border-slate-700/70 text-slate-400 hover:border-slate-500 hover:text-slate-100" aria-label="Refresh data"><RefreshCw size={17} className={loading ? 'animate-spin' : ''}/></button>
        <button onClick={() => navigate('incidents')} className="relative grid size-11 shrink-0 place-items-center rounded-lg border border-slate-700/70 text-slate-400 hover:border-slate-500 hover:text-slate-100" aria-label="Open incident notifications"><BellRing size={17}/>{data && data.metrics.open_incidents > 0 && <span className="absolute right-2 top-2 size-2 rounded-full bg-red-400"/>}</button>
      </header>

      <main className="p-4 md:p-7">
        <div className="mb-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-end"><div><h1 className="text-2xl font-semibold tracking-tight text-slate-50 md:text-[28px]">{viewCopy[activeView].title}</h1><p className="mt-2 text-sm leading-6 text-slate-400">{viewCopy[activeView].subtitle}</p></div>{data && <div className="text-xs text-slate-500">Updated <time dateTime={data.updated_at}>{new Date(data.updated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time></div>}</div>
        {error && <div role="alert" className="mb-5 flex items-center justify-between gap-4 rounded-lg border border-red-400/30 bg-red-400/10 px-4 py-3 text-sm text-red-200"><span>{error}</span><button className="min-h-11 font-medium" onClick={() => setError('')}>Dismiss</button></div>}
        {notice && <div role="status" className="mb-5 flex items-center justify-between gap-4 rounded-lg border border-teal-300/25 bg-teal-300/10 px-4 py-3 text-sm text-teal-200"><span>{notice}</span><button className="min-h-11 font-medium" onClick={() => setNotice('')}>Dismiss</button></div>}
        {loading && !data ? <div className="grid min-h-80 place-items-center"><div className="flex items-center gap-3 text-sm text-slate-400"><LoaderCircle className="animate-spin text-teal-300"/>Loading Themis control plane…</div></div> : data ? <>
          {activeView === 'overview' && <Overview data={data} query={query} onNavigate={navigate} onEvent={setSelectedEvent}/>}
          {activeView === 'incidents' && <Incidents initial={data.incident_page} refreshToken={data.updated_at} query={query} onResolve={(id) => void resolveIncident(id)} onSelect={setSelectedIncident}/>}
          {activeView === 'settings-general' && <GeneralSettings policies={data.policies} presidioSettings={data.presidio_settings} guardrailSettings={data.guardrail_settings} browserSensorSettings={data.browser_sensor_settings} endpoints={data.endpoints} onUpdate={(id, patch) => void updatePolicy(id, patch)} onUpdatePresidio={updatePresidio} onUpdateGuardrail={updateGuardrail} onUpdateBrowserSensor={updateBrowserSensor}/>}
          {activeView === 'settings-applications' && <><IdentityAccessView identity={data.identity_access} policies={data.channel_policies} onSave={saveIdentityObject} onDelete={deleteIdentityObject} onSaveConfig={saveManagedApplicationConfig}/><ConnectionProfiles profiles={data.connection_profiles} onUpdate={(id, patch) => void updateProfile(id, patch)}/></>}
          {activeView === 'settings-identity' && <IdentityAccessView identity={data.identity_access} policies={data.channel_policies} onSave={saveIdentityObject} onDelete={deleteIdentityObject} onSaveConfig={saveManagedApplicationConfig}/>}
          {activeView === 'extensions' && <ExtensionGovernanceView governance={data.extension_governance} identity={data.identity_access} onCreate={createChannelPolicy} onUpdate={updateChannelPolicy} onClone={cloneChannelPolicy} onMove={moveChannelPolicy} onDelete={deleteChannelPolicy}/>}
          {browserSection && <WebSecurityConsole section={browserSection} policies={data.channel_policies} objects={data.browser_objects} identity={data.identity_access} events={data.events} query={query} onUpdate={updateChannelPolicy} onCreate={createChannelPolicy} onClone={cloneChannelPolicy} onMove={moveChannelPolicy} onDelete={deleteChannelPolicy} onSaveObject={saveBrowserObject} onDeleteObject={deleteBrowserObject} onEvent={setSelectedEvent}/>}
          {activeView === 'ai-url-review' && <AIUrlReview refreshRevision={refreshRevision} urlVerdictSettings={data.url_verdict_settings} onUpdateUrlVerdict={updateUrlVerdict}/>}
          {activeView === 'endpoints' && <Endpoints endpoints={data.endpoints} query={query}/>}
          {activeView === 'sessions' && <Sessions key={sessionRequest?.nonce || 'sessions'} sessions={data.sessions} query={query} request={sessionRequest}/>}
          {activeView === 'shadow-ai' && <ShadowAI records={data.shadow_ai_inventory} query={query}/>}
          {activeView === 'behavior' && <BehaviorExplorer risks={data.behavior} query={query} onSession={investigateSession}/>}
          {activeView === 'integrations' && <Integrations integrations={data.integrations}/>}
        </> : <div className="rounded-xl border border-slate-700 p-8 text-center"><p className="text-slate-300">Themis Management is unavailable.</p><button onClick={() => void refresh()} className="mt-4 min-h-11 rounded-lg bg-teal-300 px-5 text-sm font-semibold text-[#082023]">Retry connection</button></div>}
      </main>
    </div>

    {selectedEvent && <Drawer title="Endpoint event evidence" onClose={() => setSelectedEvent(undefined)}><EventDetail event={selectedEvent} endpoint={data?.endpoints.find((endpoint) => endpoint.id === selectedEvent.endpoint_id)} policies={data?.channel_policies}/></Drawer>}
    {selectedIncident && <Drawer title={selectedIncident.title} onClose={() => setSelectedIncident(undefined)}><div className="space-y-5"><div className="grid grid-cols-2 gap-4">{[['Incident', selectedIncident.id], ['Status', selectedIncident.status], ['Provider', selectedIncident.provider], ['Endpoint', selectedIncident.endpoint_id], ['Severity', selectedIncident.severity], ['Session', selectedIncident.session_id]].map(([label, value]) => <div key={label}><div className="text-xs uppercase tracking-wider text-slate-500">{label}</div><div className="mt-2 break-words text-sm text-slate-200">{value}</div></div>)}</div><p className="rounded-lg border border-slate-800 bg-[#0d1b25] p-4 text-sm leading-6 text-slate-400">The decision was produced inside the mediated Themis inspection boundary. Matched secret and prompt content is withheld from this evidence view.</p>{selectedIncident.status === 'open' && <button onClick={() => void resolveIncident(selectedIncident.id)} className="min-h-11 w-full rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023]">Resolve incident</button>}</div></Drawer>}
  </div>
}

function EventDetail({ event, endpoint, policies }: { event: ThemisEvent; endpoint?: Endpoint; policies?: Bootstrap['channel_policies'] }) {
  const d = event.decision
  const model = eventDetailModel(event, endpoint, policies)
  return <div className="space-y-6">
    <div className="flex items-center justify-between"><VerdictBadge verdict={d.verdict}/><span className="text-xs text-slate-500">{new Date(event.occurred_at).toLocaleString()}</span></div>
    <div className="grid grid-cols-2 gap-5">{model.fields.map((field) => <div key={field.id} data-field-id={field.id} data-state={field.state} data-reason={field.reason}>
      <div className="text-xs uppercase tracking-wider text-slate-500">{field.label}</div>
      <div className="mt-2 break-words text-sm text-slate-200">{field.value}</div>
      {field.secondary && <div className="mt-1 break-words text-[11px] leading-4 text-slate-500">{field.secondary}</div>}
      {field.source && <div className="mt-1 text-[11px] leading-4 text-slate-500">{field.source}{field.observedAt && ` · ${new Date(field.observedAt).toLocaleString()}`}</div>}
    </div>)}</div>
    <div><h3 className="text-sm font-medium text-slate-200">Coverage</h3><p className="mt-2 rounded-lg border border-teal-300/20 bg-teal-300/[0.04] p-4 text-sm leading-6 text-slate-400">{model.coverage}</p></div>
    <div><h3 className="text-sm font-medium text-slate-200">Findings</h3>{d.findings.length ? <div className="mt-3 space-y-3">{d.findings.map((finding, index) => <div key={`${finding.rule_id}-${index}`} className="rounded-lg border border-slate-800 p-4">
      <div className="flex items-center justify-between gap-3"><span className="text-sm font-medium text-slate-200">{finding.rule_id || finding.kind}</span><span className="text-xs uppercase text-red-300">{finding.severity}</span></div>
      <p className="mt-2 text-sm leading-6 text-slate-400">{finding.description}</p>
      <p className="mt-2 text-xs text-slate-500">Source: {finding.source}{finding.confidence !== undefined && ` · Confidence: ${Math.round(finding.confidence * 100)}%`}{finding.attack_mappings?.length ? ` · MITRE ATT&CK: ${finding.attack_mappings.map((mapping) => mapping.technique_id).join(', ')}` : ''}</p>
      {finding.data_categories?.length ? <p className="mt-2 text-xs text-slate-400">Data: {finding.data_categories.join(', ')}{finding.sensitivity && ` · Sensitivity: ${finding.sensitivity}`}{finding.movement_context && ` · Movement: ${finding.movement_context}`}</p> : null}
      {finding.confidence_basis && <p className="mt-1 text-xs text-slate-500">Basis: {finding.confidence_basis}{finding.policy_version && ` · Policy: ${finding.policy_version}`}</p>}
    </div>)}</div> : <p className="mt-3 text-sm text-slate-500">{model.emptyFindings}</p>}</div>
  </div>
}
