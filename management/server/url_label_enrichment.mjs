import { completeLabel, eligibleLabelHost, failedLabel, notApplicableLabel, pendingLabel, normalizePublicLabelHost } from './url_label_enrichment_state.mjs'

const terminalStates = new Set(['classified', 'unknown', 'unavailable', 'not_applicable'])
const mediatedScope = (event) => event?.decision?.coverage?.mediated === true
  && !event?.decision?.destination_categories?.length
  && (!event?.url_label || event.url_label.status === 'pending')

export class URLLabelEnrichmentBroker {
  constructor({ lookup, persist, concurrency = 2, maxPending = 1000, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), now = () => new Date().toISOString() }) {
    Object.assign(this, { lookup, persist, concurrency, maxPending, sleep, now })
    this.queue = []
    this.keys = new Set()
    this.active = 0
    this.closed = false
    this.lastErrorClass = ''
    this.counts = { pending: 0, classified: 0, unknown: 0, unavailable: 0, not_applicable: 0 }
  }

  async reconcile(events, { refreshHosts = [] } = {}) {
    const refreshedHosts = new Set((Array.isArray(refreshHosts) ? refreshHosts : []).map((host) => normalizePublicLabelHost(host)).filter(Boolean))
    const recent = [...events].sort((a, b) => String(b.occurred_at).localeCompare(String(a.occurred_at))).slice(0, 200)
    for (const item of recent) {
      let original = item
      if (this.closed || this.keys.has(original.event_id)) continue
      if (original.url_label?.status === 'unknown' && refreshedHosts.has(normalizePublicLabelHost(original.decision?.host))) {
        original = pendingLabel({ ...original, url_label: undefined }, this.now())
      }
      if (terminalStates.has(original.url_label?.status) || !mediatedScope(original)) continue
      const host = eligibleLabelHost(original)
      if (!host) {
        const event = notApplicableLabel(original, 'invalid_destination', this.now())
        await this.persist(event)
        this.counts.not_applicable += 1
        continue
      }
      if (this.keys.size >= this.maxPending) break
      const event = pendingLabel(original, this.now())
      this.keys.add(event.event_id)
      this.counts.pending += 1
      this.queue.push({ event, host })
      try {
        await this.persist(event)
      } catch (error) {
        this.queue.pop()
        this.keys.delete(event.event_id)
        this.counts.pending -= 1
        throw error
      }
    }
    this.pump()
  }

  pump() {
    while (!this.closed && this.active < this.concurrency && this.queue.length) {
      const job = this.queue.shift()
      this.active += 1
      void this.run(job).catch(() => {
        // A terminal result is never fabricated after a persistence failure.
        // The last durable pending record can be reconciled after restart.
        this.keys.delete(job.event.event_id)
        this.counts.pending = Math.max(0, this.counts.pending - 1)
        this.lastErrorClass = 'persistence_failed'
      }).finally(() => {
        this.active -= 1
        this.pump()
      })
    }
  }

  async run({ event, host }) {
    let current = event
    for (let attempt = (current.url_label.attempts || 0) + 1; attempt <= 3; attempt += 1) {
      current = { ...current, url_label: { ...current.url_label, attempts: attempt } }
      await this.persist(current)
      let result
      try {
        result = await this.lookup(`https://${host}/`)
      } catch {
        if (attempt < 3) await this.sleep(attempt === 1 ? 60000 : 300000)
        continue
      }
      current = completeLabel(current, result, this.now())
      await this.persist(current)
      this.finish(current)
      return
    }
    current = failedLabel(current, 'provider_unavailable', this.now())
    await this.persist(current)
    this.finish(current)
  }

  finish(event) {
    this.counts.pending = Math.max(0, this.counts.pending - 1)
    this.counts[event.url_label.status] += 1
    if (event.url_label.status === 'unavailable') this.lastErrorClass = 'provider_unavailable'
  }

  status() {
    return { ...this.counts, active: this.active, queued: this.queue.length, last_error_class: this.lastErrorClass }
  }

  async close() {
    this.closed = true
    for (const job of this.queue) this.keys.delete(job.event.event_id)
    this.counts.pending = Math.max(0, this.counts.pending - this.queue.length)
    this.queue = []
    while (this.active) await new Promise((resolve) => setTimeout(resolve, 5))
  }
}
