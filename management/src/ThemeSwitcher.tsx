import { Monitor, Moon, Sun } from 'lucide-react'
import type { ThemePreference } from './theme'

const options: { value: ThemePreference; label: string; icon: typeof Sun; title: string }[] = [
  { value: 'system', label: 'System', icon: Monitor, title: 'Follow the operating-system color scheme' },
  { value: 'light', label: 'Light', icon: Sun, title: 'Use Cloud Slate light mode' },
  { value: 'dark', label: 'Dark', icon: Moon, title: 'Use Midnight SOC dark mode' },
]

export function ThemeSwitcher({ preference, onChange }: { preference: ThemePreference; onChange: (value: ThemePreference) => void }) {
  return <div className="mx-4 mb-3 rounded-lg border border-slate-800 p-2" role="group" aria-label="Color theme">
    <div className="px-2 text-[11px] font-medium uppercase tracking-wider text-slate-500">Color theme</div>
    <div className="mt-2 grid grid-cols-3 gap-1">
      {options.map(({ value, label, icon: Icon, title }) => <button
        key={value}
        type="button"
        title={title}
        aria-label={title}
        aria-pressed={preference === value}
        onClick={() => onChange(value)}
        className={`flex min-h-11 items-center justify-center gap-1.5 rounded-md px-2 text-xs transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300 ${preference === value ? 'bg-teal-300/10 font-medium text-teal-200' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'}`}
      ><Icon size={14} strokeWidth={1.8} /><span>{label}</span></button>)}
    </div>
  </div>
}
