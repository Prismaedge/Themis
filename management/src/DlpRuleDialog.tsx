import { useEffect, useState } from 'react'
import { Plus, X } from 'lucide-react'
import type { api } from './api'

type CreateRuleInput = Parameters<typeof api.createChannelPolicy>[0]

const channels = [
  ['browser_upload', 'AI browser uploads'],
  ['browser_prompt', 'AI browser prompts'],
  ['browser_download', 'Browser file downloads'],
  ['web_access', 'Web destination access'],
  ['password_reuse', 'Corporate password reuse'],
  ['phishing_protection', 'Verified phishing protection'],
  ['clipboard', 'Windows clipboard'],
  ['usb', 'USB activity'],
  ['file_access', 'File access'],
  ['desktop_app', 'Desktop AI applications'],
  ['print', 'Printing'],
  ['http', 'HTTP traffic'],
  ['mcp', 'MCP tool activity'],
  ['websocket', 'WebSocket traffic'],
] as const

const activityDefaults: Record<string, string[]> = {
  browser_upload: ['upload'], browser_prompt: ['submit'], browser_download: ['download'], web_access: ['connect'], password_reuse: ['submit'], phishing_protection: ['connect'], clipboard: ['copy'], usb: ['write'],
  file_access: ['open'], desktop_app: ['open'], print: ['print'], http: ['connect'], mcp: ['tool_call'], websocket: ['connect'],
}

const listText = (value: string) => value.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean)

export function DlpRuleDialog({ onClose, onCreate }: { onClose: () => void; onCreate: (input: CreateRuleInput) => Promise<void> }) {
  const [name, setName] = useState('')
  const [channel, setChannel] = useState('browser_upload')
  const [action, setAction] = useState<'audit' | 'warn' | 'block' | 'prevent' | 'off'>('audit')
  const [categories, setCategories] = useState('')
  const [providers, setProviders] = useState('')
  const [destinations, setDestinations] = useState('')
  const [fileExtensions, setFileExtensions] = useState('')
  const [riskCategories, setRiskCategories] = useState('')
  const [warningText, setWarningText] = useState('Sensitive content may be leaving the approved boundary.')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const listener = (event: KeyboardEvent) => { if (event.key === 'Escape' && !saving) onClose() }
    window.addEventListener('keydown', listener)
    return () => window.removeEventListener('keydown', listener)
  }, [onClose, saving])

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setSaving(true)
    setError('')
    try {
      await onCreate({
        name: name.trim(), channel, action, enabled: true,
        activity_actions: activityDefaults[channel] || [], entity_categories: listText(categories),
        endpoint_users: [], endpoint_groups: [], providers: listText(providers), destinations: listText(destinations), file_extensions: listText(fileExtensions), risk_categories: listText(riskCategories),
        warning_text: warningText.trim(), policy_url: '', override_allowed: true, override_reason_required: true,
        minimum_agent_version: ['web_access', 'browser_download', 'password_reuse', 'phishing_protection'].includes(channel) || fileExtensions.trim() ? '0.1.22' : '0.1.18',
      })
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Unable to create DLP rule')
    } finally {
      setSaving(false)
    }
  }

  const inputClass = 'mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0b1721] px-3 text-sm text-slate-200 focus:border-teal-300/60 focus:outline-none'
  return <div className="fixed inset-0 z-50 grid place-items-center overflow-y-auto bg-[#02080d]/80 p-4" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !saving) onClose() }}>
    <section role="dialog" aria-modal="true" aria-labelledby="create-dlp-title" className="my-8 w-full max-w-2xl rounded-xl border border-slate-700 bg-[#0a151e] shadow-2xl">
      <header className="flex items-start justify-between gap-4 border-b border-slate-800 px-6 py-5">
        <div><h2 id="create-dlp-title" className="text-base font-semibold text-slate-100">New DLP rule</h2><p className="mt-1 text-xs leading-5 text-slate-500">Create a signed endpoint control. Empty scope fields match all values.</p></div>
        <button type="button" aria-label="Close new DLP rule" onClick={onClose} disabled={saving} className="grid size-10 place-items-center rounded-lg text-slate-400 hover:bg-slate-800"><X size={19}/></button>
      </header>
      <form onSubmit={(event) => void submit(event)} className="space-y-5 p-6">
        <div className="grid gap-4 md:grid-cols-2">
          <label className="text-xs font-medium text-slate-400 md:col-span-2">Rule name<input required maxLength={128} autoFocus value={name} onChange={(event) => setName(event.target.value)} placeholder="Example: Block customer records to personal AI" className={inputClass}/></label>
          <label className="text-xs font-medium text-slate-400">Channel<select value={channel} onChange={(event) => setChannel(event.target.value)} className={inputClass}>{channels.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
          <label className="text-xs font-medium text-slate-400">Enforcement action<select value={action} onChange={(event) => setAction(event.target.value as typeof action)} className={inputClass}><option value="audit">Audit — record only</option><option value="warn">Warn — allow controlled override</option><option value="block">Block — prevent activity</option><option value="off">Off — bypass this rule</option></select></label>
        </div>
        <label className="block text-xs font-medium text-slate-400">Data categories / entities<textarea value={categories} onChange={(event) => setCategories(event.target.value)} placeholder={'pii, customer_data, financial_data\nHKID, CREDIT_CARD'} className={`${inputClass} min-h-20 py-3 font-mono text-xs`}/></label>
        <div className="grid gap-4 md:grid-cols-2">
          <label className="text-xs font-medium text-slate-400">Providers<textarea value={providers} onChange={(event) => setProviders(event.target.value)} placeholder={'gemini\nmicrosoft_copilot'} className={`${inputClass} min-h-20 py-3 font-mono text-xs`}/></label>
          <label className="text-xs font-medium text-slate-400">Destinations<textarea value={destinations} onChange={(event) => setDestinations(event.target.value)} placeholder={'gemini.google.com\ncopilot.cloud.microsoft'} className={`${inputClass} min-h-20 py-3 font-mono text-xs`}/></label>
        </div>
        {['browser_upload', 'browser_download'].includes(channel) && <label className="block text-xs font-medium text-slate-400">File extensions<textarea value={fileExtensions} onChange={(event) => setFileExtensions(event.target.value)} placeholder={'.exe, .msi, .scr\n.pdf, .docx'} className={`${inputClass} min-h-20 py-3 font-mono text-xs`}/></label>}
        {['web_access', 'phishing_protection'].includes(channel) && <label className="block text-xs font-medium text-slate-400">Risk categories / reputation verdicts<textarea value={riskCategories} onChange={(event) => setRiskCategories(event.target.value)} placeholder={'gambling, unknown\nphishing, malicious'} className={`${inputClass} min-h-20 py-3 font-mono text-xs`}/></label>}
        {action === 'warn' && <label className="block text-xs font-medium text-slate-400">Warning text<textarea required maxLength={500} value={warningText} onChange={(event) => setWarningText(event.target.value)} className={`${inputClass} min-h-20 py-3`}/></label>}
        <p className="rounded-lg border border-teal-300/15 bg-teal-300/[0.04] p-3 text-xs leading-5 text-slate-400">Rules evaluate detector findings and scope metadata. They do not store prompt text, attachment content, or matched sensitive values.</p>
        {error && <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{error}</div>}
        <div className="flex justify-end gap-3 border-t border-slate-800 pt-5">
          <button type="button" onClick={onClose} disabled={saving} className="min-h-11 rounded-lg border border-slate-700 px-4 text-sm text-slate-300">Cancel</button>
          <button type="submit" disabled={saving || !name.trim()} className="flex min-h-11 items-center gap-2 rounded-lg bg-teal-300 px-5 text-sm font-semibold text-[#082023] disabled:opacity-50"><Plus size={16}/>{saving ? 'Creating…' : 'Create rule'}</button>
        </div>
      </form>
    </section>
  </div>
}
