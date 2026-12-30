import { useState } from 'react'
import type { KeyboardEvent } from 'react'
import { AIUrlProcessing } from './AIUrlProcessing'
import { ReviewedUrlClassifications } from './ReviewedUrlClassifications'
import { UrlVerdictSettings } from './UrlVerdictSettings'
import { AiTrainingFeedback } from './AiTrainingFeedback'
import type { UrlVerdictSettings as UrlVerdictSettingsDto } from './types'

const sections = [
  ['processing', 'Processing'],
  ['reviewed', 'Reviewed labels'],
  ['provider', 'Provider & feeds'],
  ['feedback', 'AI feedback'],
] as const

type Section = typeof sections[number][0]

export function AIUrlReview({ urlVerdictSettings, onUpdateUrlVerdict }: {
  urlVerdictSettings: UrlVerdictSettingsDto
  onUpdateUrlVerdict: (patch: Partial<Pick<UrlVerdictSettingsDto, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale'>>) => Promise<void>
}) {
  const [active, setActive] = useState<Section>('processing')

  const select = (index: number) => {
    const id = sections[index][0]
    setActive(id)
    document.getElementById(`ai-url-tab-${id}`)?.focus()
  }
  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = index
    if (event.key === 'ArrowRight') next = (index + 1) % sections.length
    else if (event.key === 'ArrowLeft') next = (index - 1 + sections.length) % sections.length
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = sections.length - 1
    else return
    event.preventDefault()
    select(next)
  }

  return <div className="space-y-5">
    <div role="tablist" aria-label="AI URL workspace sections" className="flex gap-1 overflow-x-auto rounded-xl border border-slate-800 bg-[#0b1721] p-1">
      {sections.map(([id, label], index) => <button
        key={id} id={`ai-url-tab-${id}`} type="button" role="tab" aria-selected={active === id}
        aria-controls={`ai-url-panel-${id}`} tabIndex={active === id ? 0 : -1}
        onClick={() => setActive(id)} onKeyDown={(event) => onKeyDown(event, index)}
        className={`min-h-11 shrink-0 rounded-lg px-4 text-sm font-medium transition ${active === id ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'}`}
      >{label}</button>)}
    </div>
    <section id="ai-url-panel-processing" role="tabpanel" aria-labelledby="ai-url-tab-processing" hidden={active !== 'processing'}><AIUrlProcessing/></section>
    <section id="ai-url-panel-reviewed" role="tabpanel" aria-labelledby="ai-url-tab-reviewed" hidden={active !== 'reviewed'}><ReviewedUrlClassifications/></section>
    <section id="ai-url-panel-provider" role="tabpanel" aria-labelledby="ai-url-tab-provider" hidden={active !== 'provider'}><UrlVerdictSettings settings={urlVerdictSettings} onUpdate={onUpdateUrlVerdict}/></section>
    <section id="ai-url-panel-feedback" role="tabpanel" aria-labelledby="ai-url-tab-feedback" hidden={active !== 'feedback'}><AiTrainingFeedback/></section>
  </div>
}
