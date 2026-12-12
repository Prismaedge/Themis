// Aggregate endpoint-local Numbat telemetry without exporting source content.
export function numbatMetrics(events = []) {
  const result = { events: 0, findings: 0, dlp_findings: 0, entropy: { high: 0, medium: 0, low: 0 }, agents: new Set() }
  for (const event of events) {
    const decision = event.decision || {}
    const sensor = decision.sensor || {}
    if (sensor.name !== 'numbat') continue
    result.events += 1
    if (decision.attribution?.provider) result.agents.add(decision.attribution.provider)
    if (['high', 'medium', 'low'].includes(sensor.entropy_band)) result.entropy[sensor.entropy_band] += 1
    for (const finding of decision.findings || []) {
      result.findings += 1
      if (finding.kind === 'secret_or_dlp' || finding.kind === 'pii') result.dlp_findings += 1
    }
  }
  return { ...result, agents: [...result.agents].sort() }
}
