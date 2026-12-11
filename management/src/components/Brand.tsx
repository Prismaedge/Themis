import { ShieldCheck } from 'lucide-react'

export function Brand({ compact = false }: { compact?: boolean }) {
  return <div className="flex items-center gap-3">
    <div className="grid size-10 shrink-0 place-items-center rounded-lg border border-teal-300/30 bg-teal-300/10 text-teal-300"><ShieldCheck size={21} strokeWidth={1.8} /></div>
    {!compact && <div><div className="text-[17px] font-semibold tracking-[0.16em] text-slate-100">THEMIS</div><div className="text-[10px] uppercase tracking-[0.2em] text-slate-500">AI endpoint security</div></div>}
  </div>
}
