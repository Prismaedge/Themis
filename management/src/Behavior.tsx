import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowRight, CircleHelp, Database, Eye, MessagesSquare, RefreshCw, ShieldAlert } from 'lucide-react'
import { Sankey, ResponsiveContainer } from 'recharts'
import { api } from './api'
import type { BehaviorFilters } from './api'
import type { BehaviorFlow, BehaviorResponse, BehaviorRisk, SessionReference } from './types'
import { Empty, Panel } from './components/UI'
import { Behavior as BehaviorRisks } from './views'
import { dominantFlaggedFlow, severityColors } from './behaviorTakeaway'
import { FlaggedSessionsRail, KeyTakeaway } from './BehaviorHighlight'
import { behaviorLayoutClass, behaviorLinkOpacity, behaviorNodeColor, flowIDsForNode, flowIsHighlighted, horizontalRevealOffset, type BehaviorNodeStage } from './behaviorVisibility'
const initialFilters = { provider: 'all', intent: 'all', classification: 'all', destination: 'all', severity: 'all' }

type GraphNode = { name: string; stage: BehaviorNodeStage }
type GraphLink = { source: number; target: number; value: number; color: string; flowIDs: string[]; label: string }
type NodePreview = { stage: BehaviorNodeStage; name: string }

function FlowNode({ x = 0, y = 0, dx = 0, dy = 0, payload, selected, previewNode, onPreviewNode, onClearPreview }: {
  x?: number; y?: number; dx?: number; dy?: number; payload?: GraphNode; selected?: BehaviorFlow
  previewNode?: NodePreview; onPreviewNode: (stage: BehaviorNodeStage, name: string) => void; onClearPreview: () => void
}) {
  const destination = payload?.stage === 'destination'
  const label = payload?.name || ''
  const nodeSelected = Boolean(payload && selected && selected[payload.stage] === payload.name)
  const nodePreviewed = Boolean(payload && previewNode?.stage === payload.stage && previewNode.name === payload.name)
  const nodeActive = nodeSelected || nodePreviewed
  const short = label.length > 30 ? `${label.slice(0, 29)}…` : label
  return <g
    data-selected-node={nodeSelected ? 'true' : undefined} data-preview-node={nodePreviewed ? 'true' : undefined} data-stage={payload?.stage}
    onMouseEnter={() => payload && onPreviewNode(payload.stage, payload.name)} onMouseLeave={onClearPreview}
  >
    <rect x={x} y={y} width={Math.max(dx, 8)} height={Math.max(dy, 2)} rx={2} fill={behaviorNodeColor(nodeActive)} fillOpacity={nodeActive ? 0.95 : 0.72} style={{ transition: 'fill 220ms ease, fill-opacity 220ms ease' }} />
    <text x={destination ? x - 9 : x + Math.max(dx, 8) + 9} y={y + dy / 2} textAnchor={destination ? 'end' : 'start'} dominantBaseline="middle" fill={nodeActive ? '#f8fafc' : '#cbd5e1'} fontSize={12} style={{ transition: 'fill 220ms ease' }}>
      {short}<title>{label}</title>
    </text>
  </g>
}

function FlowLink({ sourceX = 0, sourceY = 0, sourceControlX = 0, targetX = 0, targetY = 0, targetControlX = 0, linkWidth = 1, payload, onSelect, selectedID, previewFlowIDs, onPreviewLinks, onClearPreview }: {
  sourceX?: number; sourceY?: number; sourceControlX?: number; targetX?: number; targetY?: number; targetControlX?: number; linkWidth?: number; payload?: GraphLink
  onSelect: (flowIDs: string[]) => void; selectedID: string; previewFlowIDs: string[]
  onPreviewLinks: (flowIDs: string[]) => void; onClearPreview: () => void
}) {
  const flowIDs = payload?.flowIDs || []
  const highlighted = flowIsHighlighted(flowIDs, selectedID, previewFlowIDs)
  const previewed = flowIDs.some((id) => previewFlowIDs.includes(id))
  return <path d={`M${sourceX},${sourceY} C${sourceControlX},${sourceY} ${targetControlX},${targetY} ${targetX},${targetY}`}
    fill="none" pointerEvents="stroke" stroke={payload?.color || severityColors.other}
    strokeOpacity={behaviorLinkOpacity(highlighted, Boolean(selectedID || previewFlowIDs.length))} strokeWidth={Math.max(1, linkWidth) + (highlighted ? 1.25 : 0)}
    style={{ transition: 'stroke-opacity 220ms ease, stroke-width 220ms ease' }}
    data-selected-flow={flowIDs.includes(selectedID) ? 'true' : undefined} data-preview-flow={previewed ? 'true' : undefined}
    role="button" tabIndex={0} aria-label={`Investigate ${payload?.label || 'behavior path'}`} className="cursor-pointer outline-none"
    onClick={() => { onClearPreview(); onSelect(flowIDs) }} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onClearPreview(); onSelect(flowIDs) } }}
    onMouseEnter={() => onPreviewLinks(flowIDs)} onMouseLeave={onClearPreview} onFocus={() => onPreviewLinks(flowIDs)} onBlur={onClearPreview}>
    <title>{payload?.label || 'Investigate behavior path'}</title>
  </path>
}

function graphData(flows: BehaviorFlow[]) {
  const nodes: GraphNode[] = []
  const indices = new Map<string, number>()
  const links = new Map<string, GraphLink>()
  const priority = [severityColors.critical, severityColors.high, severityColors.medium, severityColors.low, severityColors.other]
  const addNode = (stage: GraphNode['stage'], name: string) => {
    const key = `${stage}\0${name}`
    if (!indices.has(key)) { indices.set(key, nodes.length); nodes.push({ name, stage }) }
    return indices.get(key)!
  }
  const addLink = (source: number, target: number, flow: BehaviorFlow) => {
    const key = `${source}:${target}`
    const color = severityColors[flow.severity]
    const existing = links.get(key)
    if (existing) {
      existing.value += flow.session_count
      if (!existing.flowIDs.includes(flow.id)) existing.flowIDs.push(flow.id)
      if (priority.indexOf(color) < priority.indexOf(existing.color)) existing.color = color
    } else links.set(key, {
      source, target, value: flow.session_count, color, flowIDs: [flow.id],
      label: `${flow.intent} → ${flow.classification} → ${flow.destination}`,
    })
  }
  for (const flow of flows) {
    const intent = addNode('intent', flow.intent)
    const classification = addNode('classification', flow.classification)
    const destination = addNode('destination', flow.destination)
    addLink(intent, classification, flow)
    addLink(classification, destination, flow)
  }
  return { nodes, links: [...links.values()] }
}

function FilterSelect({ label, value, values, onChange }: { label: string; value: string; values: string[]; onChange: (value: string) => void }) {
  return <label className="block text-xs font-medium text-slate-400">{label}
    <select value={value} onChange={(event) => onChange(event.target.value)} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200">
      <option value="all">All</option>{values.map((item) => <option key={item} value={item}>{item}</option>)}
    </select>
  </label>
}

function SummaryCard({ label, value, note, icon: Icon }: { label: string; value: number; note: string; icon: typeof MessagesSquare }) {
  return <div className="rounded-xl border border-slate-700/50 bg-[#0b1721] p-5">
    <div className="flex items-center justify-between"><span className="text-xs font-medium uppercase tracking-wider text-slate-500">{label}</span><Icon size={17} className="text-teal-300" /></div>
    <div className="mt-3 text-3xl font-semibold tracking-tight text-slate-100">{value}</div><p className="mt-1 text-xs leading-5 text-slate-500">{note}</p>
  </div>
}

export function BehaviorExplorer({ risks, query, onSession }: { risks: BehaviorRisk[]; query: string; onSession: (reference: SessionReference) => void }) {
  const [filters, setFilters] = useState(initialFilters)
  const [data, setData] = useState<BehaviorResponse>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)
  const [display, setDisplay] = useState<'graph' | 'table'>('graph')
  const [selectedID, setSelectedID] = useState('')
  const [previewFlowIDs, setPreviewFlowIDs] = useState<string[]>([])
  const [previewNode, setPreviewNode] = useState<NodePreview>()
  const requestID = useRef(0)
  const closed = useRef(false)
  const graphViewport = useRef<HTMLDivElement>(null)

  const load = useCallback(async (currentFilters: BehaviorFilters) => {
    const currentRequest = ++requestID.current
    setLoading(true)
    try {
      const result = await api.behavior(currentFilters)
      if (currentRequest !== requestID.current) return
      closed.current = false
      setData(result); setSelectedID(''); setError('')
    } catch (cause) {
      if (currentRequest === requestID.current) setError(cause instanceof Error ? cause.message : 'Unable to load behavior evidence')
    } finally { if (currentRequest === requestID.current) setLoading(false) }
  }, [])
  useEffect(() => { void load(filters) }, [load, filters, reload])

  const visibleFlows = useMemo(() => (data?.flows || []).filter((flow) => !query || JSON.stringify(flow).toLowerCase().includes(query.toLowerCase())), [data, query])
  const graph = useMemo(() => graphData(visibleFlows), [visibleFlows])
  const takeaway = useMemo(() => dominantFlaggedFlow(visibleFlows), [visibleFlows])
  useEffect(() => { if (!closed.current) setSelectedID(takeaway?.id || '') }, [takeaway])
  const selected = visibleFlows.find((flow) => flow.id === selectedID)
  const clearPreview = () => { setPreviewFlowIDs([]); setPreviewNode(undefined) }
  const previewLinks = (flowIDs: string[]) => { setPreviewNode(undefined); setPreviewFlowIDs(flowIDs) }
  const onPreviewNode = (stage: BehaviorNodeStage, name: string) => {
    setPreviewNode({ stage, name })
    setPreviewFlowIDs(flowIDsForNode(visibleFlows, stage, name))
  }
  useEffect(() => { setPreviewFlowIDs([]); setPreviewNode(undefined) }, [visibleFlows])
  useEffect(() => {
    if (display !== 'graph') return
    const frame = requestAnimationFrame(() => {
      const viewport = graphViewport.current
      if (!selectedID) {
        viewport?.scrollTo({ left: 0, behavior: 'smooth' })
        return
      }
      const target = viewport?.querySelector('[data-selected-node="true"][data-stage="destination"]') || viewport?.querySelector('[data-selected-flow="true"]')
      if (!viewport || !target) return
      const offset = horizontalRevealOffset(viewport.getBoundingClientRect(), target.getBoundingClientRect())
      if (offset) viewport.scrollTo({ left: viewport.scrollLeft + offset, behavior: 'smooth' })
    })
    return () => cancelAnimationFrame(frame)
  }, [display, graph, selectedID, selected?.id])
  const update = (key: keyof typeof initialFilters, value: string) => setFilters((current) => ({ ...current, [key]: value }))
  const filtersActive = Object.values(filters).some((value) => value !== 'all')

  return <div className="space-y-5">
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <SummaryCard label="Observed sessions" value={data?.summary.sessions || 0} note="Decoded Copilot, Gemini, and other retained sessions" icon={MessagesSquare} />
      <SummaryCard label="Sensitive data" value={data?.summary.sensitive_sessions || 0} note="At least one classified data signal" icon={Database} />
      <SummaryCard label="Unknown intent" value={data?.summary.unknown_intent_sessions || 0} note="No reliable purpose metadata; never fabricated" icon={CircleHelp} />
      <SummaryCard label="Shadow AI" value={data?.summary.shadow_ai_sessions || 0} note="Sessions involving discovered, unclassified providers" icon={Eye} />
    </div>

    <Panel title="Investigation scope" detail="Filters run against redacted Management metadata; this view does not inspect or score message bodies" action={<button onClick={() => setFilters(initialFilters)} disabled={!filtersActive} className="min-h-10 rounded-lg border border-slate-700 px-3 text-xs text-slate-300 hover:border-teal-300/50 disabled:cursor-not-allowed disabled:opacity-40">Reset filters</button>}>
      <div className="grid gap-4 p-5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        <FilterSelect label="Provider" value={filters.provider} values={data?.options.providers || []} onChange={(value) => update('provider', value)} />
        <FilterSelect label="Intent" value={filters.intent} values={data?.options.intents || []} onChange={(value) => update('intent', value)} />
        <FilterSelect label="Data classification" value={filters.classification} values={data?.options.classifications || []} onChange={(value) => update('classification', value)} />
        <FilterSelect label="Destination" value={filters.destination} values={data?.options.destinations || []} onChange={(value) => update('destination', value)} />
        <FilterSelect label="Highest severity" value={filters.severity} values={['critical', 'high', 'medium', 'low', 'other']} onChange={(value) => update('severity', value)} />
      </div>
    </Panel>

    {error && <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-400/30 bg-red-400/10 px-4 py-3 text-sm text-red-200"><span>{error}</span><button onClick={() => setReload((value) => value + 1)} className="min-h-10 rounded border border-red-300/30 px-3">Retry</button></div>}

    <Panel title="How sensitive data moved and for what purpose" detail={data?.counting || 'Distinct sessions per path'} action={<div className="flex items-center gap-2">
      <div className="flex rounded-lg border border-slate-700 p-1" aria-label="Behavior display mode">
        <button aria-pressed={display === 'graph'} onClick={() => setDisplay('graph')} className={`min-h-9 rounded px-3 text-xs ${display === 'graph' ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400'}`}>Graph</button>
        <button aria-pressed={display === 'table'} onClick={() => setDisplay('table')} className={`min-h-9 rounded px-3 text-xs ${display === 'table' ? 'bg-teal-300/10 text-teal-200' : 'text-slate-400'}`}>Path table</button>
      </div>
      <button onClick={() => setReload((value) => value + 1)} className="grid size-10 place-items-center rounded-lg border border-slate-700 text-slate-400 hover:text-teal-200" aria-label="Refresh behavior evidence"><RefreshCw size={15} className={loading ? 'animate-spin' : ''} /></button>
    </div>}>
      {loading && !data ? <div role="status" className="grid min-h-80 place-items-center text-sm text-slate-400">Loading redacted behavior evidence…</div> : visibleFlows.length ? <>
        <KeyTakeaway flow={takeaway} severity={filters.severity} onSeverity={(value) => update('severity', value)} />
        <div className={behaviorLayoutClass(Boolean(selected))}>
          <div className="min-w-0 overflow-hidden">
        {display === 'graph' ? <>
          <div className="hidden p-4 sm:block">
            <div className="grid grid-cols-3 gap-4 px-3 pb-2 text-[11px] font-medium uppercase tracking-wider text-slate-500"><span>Observed purpose</span><span className="text-center">Data classification</span><span className="text-right">Observed destination</span></div>
            <div ref={graphViewport} className="h-[440px] w-full overflow-x-auto overflow-y-hidden" aria-label="Intent, sensitive-data classification, and destination flow graph">
              <div className="h-full min-w-[720px]">
                <ResponsiveContainer width="100%" height="100%"><Sankey
                  data={graph}
                  node={<FlowNode selected={selected} previewNode={previewNode} onPreviewNode={onPreviewNode} onClearPreview={clearPreview} />}
                  link={<FlowLink selectedID={selectedID} previewFlowIDs={previewFlowIDs} onPreviewLinks={previewLinks} onClearPreview={clearPreview} onSelect={(flowIDs) => { closed.current = false; setSelectedID(flowIDs[0] || '') }} />}
                  nodeWidth={9} nodePadding={22} margin={{ top: 12, right: 160, bottom: 12, left: 160 }} iterations={24}
                /></ResponsiveContainer>
              </div>
            </div>
            <label className="mx-auto block max-w-3xl text-xs font-medium text-slate-400">Select a complete path to investigate
              <select value={selectedID} onChange={(event) => { closed.current = false; setSelectedID(event.target.value) }} className="mt-2 min-h-11 w-full rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-sm text-slate-200">
                <option value="">Choose an intent → classification → destination path</option>
                {visibleFlows.map((flow) => <option key={flow.id} value={flow.id}>{flow.intent} → {flow.classification} → {flow.destination} ({flow.session_count})</option>)}
              </select>
            </label>
          </div>
          <div className="divide-y divide-slate-800 sm:hidden" aria-label="Behavior paths">
            {visibleFlows.map((flow) => <button key={flow.id} onClick={() => { closed.current = false; setSelectedID(flow.id) }} className="min-h-16 w-full px-5 py-4 text-left transition hover:bg-slate-800/35 focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-teal-300">
              <span className="block text-sm font-medium leading-6 text-slate-200">{flow.intent} → {flow.classification}</span>
              <span className="mt-1 flex items-center justify-between gap-3 text-xs text-slate-400"><span>{flow.destination} · {flow.session_count} sessions</span><ArrowRight size={15} /></span>
            </button>)}
          </div>
        </> : <div className="divide-y divide-slate-800">
          {visibleFlows.map((flow) => <button key={flow.id} onClick={() => { closed.current = false; setSelectedID(flow.id) }} className="grid min-h-16 w-full gap-2 px-5 py-4 text-left hover:bg-slate-800/35 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_100px] md:items-center">
            <span className="text-sm text-slate-200">{flow.intent}<span className="ml-2 text-[10px] uppercase text-slate-500">{flow.intent_origin}</span></span>
            <span className="text-sm text-slate-300">{flow.classification}</span><span className="text-sm text-slate-300">{flow.destination}</span>
            <span className="flex items-center justify-between text-xs" style={{ color: severityColors[flow.severity] }}>{flow.session_count} sessions<ArrowRight size={15} /></span>
          </button>)}
        </div>}
        <div className="flex flex-wrap gap-x-5 gap-y-2 border-t border-slate-800 px-5 py-3 text-[11px] text-slate-500">
          {(['critical', 'high', 'medium', 'other'] as const).map((severity) => <span key={severity} className="flex items-center gap-2 capitalize"><span className="h-1 w-5 rounded-full" style={{ backgroundColor: severityColors[severity] }} />{severity}</span>)}
          {data?.flows_limited && <span>Showing {data.flows.length} of {data.total_flows} paths. Apply filters to narrow the evidence.</span>}
        </div>
          </div>
          {selected && <FlaggedSessionsRail flow={selected} onSession={onSession} onClose={() => { closed.current = true; setSelectedID('') }} />}
        </div>
      </> : <Empty>No decoded, redacted AI sessions match this investigation scope. Connection-only telemetry is intentionally excluded.</Empty>}
    </Panel>

    <div className="rounded-lg border border-teal-300/20 bg-teal-300/[0.04] px-4 py-3 text-xs leading-5 text-slate-400"><ShieldAlert size={15} className="mr-2 inline text-teal-300" />Purpose is shown as declared, inferred, or unknown. Graph paths contain no raw prompts, response bodies, credentials, or sensitive values. Opening a session reveals only its existing redacted evidence.</div>
    <BehaviorRisks risks={risks} query={query} />
  </div>
}
