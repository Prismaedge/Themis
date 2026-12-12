export function Brand({ compact = false }: { compact?: boolean }) {
  return <div className="flex items-center gap-3">
    <img src="/themis-logo.png" alt="Themis logo" className="size-10 shrink-0 rounded-lg border border-teal-300/30 bg-white object-contain p-1" />
    {!compact && <div><div className="text-[17px] font-semibold tracking-[0.16em] text-slate-100">THEMIS</div><div className="text-[10px] uppercase tracking-[0.2em] text-slate-500">AI endpoint security</div></div>}
  </div>
}
