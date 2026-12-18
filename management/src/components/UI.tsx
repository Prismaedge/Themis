import type { ReactNode } from 'react'
import { X } from 'lucide-react'

export function VerdictBadge({ verdict }: { verdict: string }) {
  const style = verdict === 'block' ? 'border-red-400/30 bg-red-400/10 text-red-300' : verdict === 'redact' ? 'border-amber-300/30 bg-amber-300/10 text-amber-200' : 'border-teal-300/25 bg-teal-300/10 text-teal-200'
  return <span className={`inline-flex rounded-full border px-2.5 py-1 text-[11px] font-medium uppercase tracking-wider ${style}`}>{verdict}</span>
}

export function StatusDot({ status }: { status: string }) {
  const color = status === 'online' || status === 'active' ? 'bg-teal-300' : status === 'degraded' ? 'bg-amber-300' : status === 'ready' ? 'bg-sky-300' : 'bg-slate-500'
  return <span className="inline-flex items-center gap-2 capitalize"><span className={`size-2 rounded-full ${color}`} />{status}</span>
}

export function Panel({ title, detail, action, children, className = '' }: { title: string; detail?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`rounded-xl border border-slate-700/50 bg-[#0b1721] ${className}`}>
    <header className="flex items-start justify-between gap-4 border-b border-slate-700/40 px-5 py-4">
      <div><h2 className="text-sm font-semibold text-slate-100">{title}</h2>{detail && <p className="mt-1 text-xs leading-5 text-slate-400">{detail}</p>}</div>{action}
    </header>
    {children}
  </section>
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="grid min-h-40 place-items-center p-8 text-center text-sm text-slate-400">{children}</div>
}

export function Drawer({ title, onClose, children, wide = false }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  return <div className="fixed inset-0 z-40 flex justify-end bg-[#02080d]/75" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
    <aside role="dialog" aria-modal="true" aria-label={title} className={`h-full w-full overflow-y-auto border-l border-slate-700 bg-[#0a151e] shadow-2xl ${wide ? 'sm:max-w-2xl lg:max-w-3xl' : 'max-w-lg'}`}>
      <div className="sticky top-0 z-10 flex items-center justify-between border-b border-slate-700/60 bg-[#0a151e] px-6 py-5"><h2 className="text-base font-semibold text-slate-100">{title}</h2><button className="grid size-11 place-items-center rounded-lg text-slate-400 hover:bg-slate-800 hover:text-slate-100" onClick={onClose} aria-label="Close details"><X size={20} /></button></div>
      <div className="p-6">{children}</div>
    </aside>
  </div>
}

export function Time({ value }: { value: string }) {
  return <time dateTime={value} title={new Date(value).toLocaleString()}>{new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time>
}
