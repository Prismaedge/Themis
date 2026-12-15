import type { BehaviorFlow } from './types'

export const severityColors: Record<BehaviorFlow['severity'], string> = {
  critical: 'var(--severity-critical)', high: 'var(--severity-high)', medium: 'var(--severity-medium)', low: 'var(--severity-low)', other: 'var(--severity-other)',
}

const severityWeight: Record<BehaviorFlow['severity'], number> = { other: 0, low: 1, medium: 2, high: 3, critical: 4 }

export function dominantFlaggedFlow(flows: BehaviorFlow[]): BehaviorFlow | undefined {
  return flows
    .filter((flow) => (flow.severity === 'critical' || flow.severity === 'high') && flow.classification !== 'No sensitive data')
    .sort((left, right) => right.session_count - left.session_count
      || severityWeight[right.severity] - severityWeight[left.severity]
      || right.last_seen.localeCompare(left.last_seen))[0]
}

export function formatKeyTakeaway(flow: BehaviorFlow | undefined): string {
  if (!flow) return ''
  return `Most flagged sessions were about ${flow.intent}, touched ${flow.classification} and landed in ${flow.destination}.`
}
