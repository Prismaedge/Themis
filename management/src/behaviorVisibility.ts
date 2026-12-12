import type { BehaviorFlow } from './types'

export interface HorizontalBounds {
  left: number
  right: number
}

// Returns the smallest horizontal scroll delta that reveals the selected target.
// A zero-width target and an already-visible target must not move the canvas.
export function horizontalRevealOffset(viewport: HorizontalBounds, target: HorizontalBounds): number {
  if (target.right <= target.left) return 0
  if (target.left < viewport.left) return target.left - viewport.left
  if (target.right > viewport.right) return target.right - viewport.right
  return 0
}

export function behaviorNodeColor(selected: boolean): string {
  return selected ? '#cbd5e1' : '#64748b'
}

export function behaviorLinkOpacity(highlighted: boolean, hasSelection: boolean): number {
  if (highlighted) return 0.82
  return hasSelection ? 0.14 : 0.38
}

export type BehaviorNodeStage = 'intent' | 'classification' | 'destination'
type FlowNodeFields = Pick<BehaviorFlow, 'id' | 'intent' | 'classification' | 'destination'>

export function flowIDsForNode(flows: FlowNodeFields[], stage: BehaviorNodeStage, name: string): string[] {
  return flows.filter((flow) => flow[stage] === name).map((flow) => flow.id)
}

export function flowIsHighlighted(flowIDs: string[], selectedID: string, previewFlowIDs: string[]): boolean {
  return flowIDs.includes(selectedID) || flowIDs.some((id) => previewFlowIDs.includes(id))
}

export function behaviorLayoutClass(hasSelectedFlow: boolean): string {
  return hasSelectedFlow ? 'xl:grid xl:grid-cols-[minmax(0,1fr)_360px]' : 'min-w-0'
}
