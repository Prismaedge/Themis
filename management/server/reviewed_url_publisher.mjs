import { getReviewedPolicyMetadata, recordReviewedPublication, reviewedSnapshot } from './reviewed_url_classifications.mjs'
import { publishReviewedVerdicts } from './url_verdict.mjs'

export class ReviewedUrlPublisher {
  constructor({ env = process.env, fetcher = fetch, onPublished } = {}) {
    this.env = env
    this.fetcher = fetcher
    this.onPublished = onPublished
    this.queue = Promise.resolve()
  }

  publish(store, persist) {
    const operation = this.queue.then(async () => {
      const snapshot = reviewedSnapshot(store)
      if (snapshot.revision === 0) return { revision: 0, entry_count: 0, provider_version: '' }
      try {
        const result = await publishReviewedVerdicts(store, snapshot, this.env, this.fetcher)
        recordReviewedPublication(store, 'published', '', snapshot.revision)
        await persist(store)
        if (this.onPublished) {
          try { await this.onPublished(store, snapshot) } catch { /* enrichment recovery cannot roll back confirmed provider publication */ }
        }
        return result
      } catch (error) {
        recordReviewedPublication(store, 'failed', Number.isInteger(error.statusCode) ? `http_${error.statusCode}` : 'unavailable')
        await persist(store)
        throw error
      }
    })
    this.queue = operation.catch(() => undefined)
    return operation
  }

  async start(store, persist) {
    if (getReviewedPolicyMetadata(store).revision === 0) return
    try { await this.publish(store, persist) } catch { /* recorded failed publication; Management remains available */ }
  }
}
