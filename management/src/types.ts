export type Verdict = 'allow' | 'block' | 'redact'
export type View = 'overview' | 'incidents' | 'policies' | 'endpoints' | 'conversations' | 'behavior' | 'integrations'

export interface Finding { source: string; kind: string; rule_id?: string; severity: string; action: string; description: string }
export interface Decision {
  id: string; session_id: string; verdict: Verdict; transport: string; direction: string; created_at: string
  attribution: { provider: string; channel: string; evidence: string; confidence: number; shadow_ai: boolean }
  findings: Finding[]; coverage: { mediated: boolean; content_inspected: boolean }
}
export interface AtlasEvent { event_id: string; endpoint_id: string; occurred_at: string; decision: Decision; redacted_text?: string }
export interface Incident { id: string; event_id: string; title: string; provider: string; endpoint_id: string; severity: string; status: string; occurred_at: string; session_id: string; kind: string; resolved_at?: string }
export interface Policy { id: string; name: string; category: string; enabled: boolean; action: string; scope: string; description: string; updated_at: string }
export interface Endpoint { id: string; hostname: string; user: string; os: string; version: string; status: string; coverage: string; last_seen: string; policy: string }
export interface Conversation { id: string; provider: string; endpoint_id: string; started_at: string; last_seen: string; verdicts: Verdict[]; messages: { id: string; direction: string; occurred_at: string; verdict: Verdict; content: string }[] }
export interface BehaviorRisk { endpoint_id: string; provider: string; score: number; risk: 'low' | 'medium' | 'high'; reasons: string[]; events: number; blocked: number; redactions: number; sessions: number; last_seen: string }
export interface Bootstrap {
  updated_at: string
  metrics: { mediated_flows: number; throughput_per_hour: number; open_incidents: number; blocked: number; shadow_ai: number; protected_endpoints: number; redactions: number; series: { label: string; total: number; blocked: number }[] }
  events: AtlasEvent[]; incidents: Incident[]; policies: Policy[]; endpoints: Endpoint[]; conversations: Conversation[]; behavior: BehaviorRisk[]
  integrations: { name: string; status: string; detail: string }[]
}
