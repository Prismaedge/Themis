import { createHash } from 'node:crypto'
import pg from 'pg'

// PostgreSQL JSONB rejects NUL and unpaired UTF-16 surrogates produced by
// lossy provider decoding. Normalize a copy at the persistence boundary; valid
// Unicode (including surrogate pairs) and the caller's original event remain
// unchanged.
function jsonbSafeString(value) {
  return value.replaceAll('\u0000', '�').replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, (match) => match.length === 2 ? match : '�')
}

function jsonbSafeValue(value) {
  if (typeof value === 'string') return jsonbSafeString(value)
  if (Array.isArray(value)) return value.map(jsonbSafeValue)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [jsonbSafeString(key), jsonbSafeValue(item)]))
  }
  return value
}
import { PutObjectCommand, S3Client } from '@aws-sdk/client-s3'

function reconcileRecords(persistent = [], recovered = []) {
  const result = [...persistent]
  const positions = new Map(result.map((item, index) => [item.id, index]))
  for (const candidate of recovered) {
    const index = positions.get(candidate.id)
    if (index === undefined) {
      positions.set(candidate.id, result.length)
      result.push(candidate)
    } else if (String(candidate.updated_at || '') > String(result[index].updated_at || '')) {
      result[index] = candidate
    }
  }
  return result
}

export function reconcileRecoveredMetadata(legacyStore, persistentStore) {
  const result = { ...persistentStore }
  for (const field of ['policies', 'connection_profiles']) {
    if (Array.isArray(legacyStore[field])) result[field] = reconcileRecords(persistentStore[field], legacyStore[field])
  }
  const localPresidio = legacyStore.presidio_settings
  const persistentPresidio = persistentStore.presidio_settings
  if (localPresidio && (!persistentPresidio || String(localPresidio.updated_at || '') > String(persistentPresidio.updated_at || ''))) {
    result.presidio_settings = localPresidio
  }
  const localGuardrail = legacyStore.guardrail_settings
  const persistentGuardrail = persistentStore.guardrail_settings
  if (localGuardrail && (!persistentGuardrail || String(localGuardrail.updated_at || '') > String(persistentGuardrail.updated_at || ''))) {
    result.guardrail_settings = localGuardrail
  }
  result.updated_at = [persistentStore.updated_at, legacyStore.updated_at].filter(Boolean).sort().at(-1) || new Date().toISOString()
  return result
}

// The optional production store owns Postgres/S3 integration behind one
// adapter. Existing deployments keep their JSONL store until explicitly enabled.
export class PersistentStore {
  constructor({ pool, archive }) {
    this.pool = pool
    this.archive = archive
  }

  async load(legacyStore) {
    await this.pool.query(`CREATE TABLE IF NOT EXISTS themis_state (id TEXT PRIMARY KEY, payload JSONB NOT NULL)`)
    await this.pool.query(`CREATE TABLE IF NOT EXISTS themis_events (event_id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL, occurred_at TIMESTAMPTZ NOT NULL, payload JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`)
    await this.pool.query(`CREATE INDEX IF NOT EXISTS themis_events_occurred_at ON themis_events (occurred_at DESC)`)
    const state = await this.pool.query(`SELECT payload FROM themis_state WHERE id = 'singleton'`)
    if (!state.rows.length || state.rows[0].payload.themis_legacy_migrated !== true) {
      await this.saveMetadata({ ...legacyStore, themis_legacy_migrated: false })
      // Upserts are idempotent, so a failed migration can retry without losing
      // partially imported history. The completion marker prevents stale
      // legacy records from overwriting newer enrichment after restart.
      await this.appendEvents(legacyStore.events || [])
      await this.saveMetadata({ ...legacyStore, themis_legacy_migrated: true })
    }
    const recovered = state.rows.length && state.rows[0].payload.themis_legacy_migrated === true
      ? reconcileRecoveredMetadata(legacyStore, state.rows[0].payload)
      : { ...legacyStore, themis_legacy_migrated: true, events: [] }
    // Reconnection must not replace newer local console changes with stale
    // database metadata. Persist the timestamp-reconciled winner before serving.
    await this.saveMetadata(recovered)
    // A later fallback to JSONL may have retained events created after the last
    // Supabase migration. Import only IDs absent from Postgres before selecting
    // the authoritative recovered history; existing enriched Postgres records
    // win over stale local copies with the same ID.
    const existingEvents = await this.pool.query('SELECT event_id FROM themis_events')
    const existingIDs = new Set(existingEvents.rows.map((row) => row.event_id))
    const missingEvents = (legacyStore.events || []).filter((event) => event.event_id && !existingIDs.has(event.event_id))
    await this.appendEvents(missingEvents)
    const events = await this.pool.query('SELECT payload FROM themis_events ORDER BY occurred_at ASC')
    return { ...recovered, events: events.rows.map((row) => row.payload) }
  }

  async save(store, batch) {
    await this.appendEvents(batch)
    await this.saveMetadata(store)
  }

  async saveMetadata(store) {
    const payload = { ...store, events: [] }
    await this.pool.query(`INSERT INTO themis_state (id, payload) VALUES ('singleton', $1) ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload`, [payload])
  }

  async appendEvents(events) {
    if (!events.length) return
    const client = await this.pool.connect()
    try {
      await client.query('BEGIN')
      for (const event of events) {
        if (!event.event_id || !event.endpoint_id || !event.occurred_at) throw new Error('event identity and timestamp are required')
        await client.query(`INSERT INTO themis_events (event_id, endpoint_id, occurred_at, payload) VALUES ($1, $2, $3, $4) ON CONFLICT (event_id) DO UPDATE SET payload = EXCLUDED.payload, endpoint_id = EXCLUDED.endpoint_id, occurred_at = EXCLUDED.occurred_at, updated_at = now()`, [event.event_id, event.endpoint_id, event.occurred_at, jsonbSafeValue(event)])
      }
      await client.query('COMMIT')
      // Archive only committed evidence; a rolled-back event must not appear
      // as a standalone S3 artifact without its Management record.
      if (this.archive) for (const event of events) this.archive.enqueue(event)
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    } finally {
      client.release()
    }
  }

  async close() {
    if (this.archive) await this.archive.close()
    await this.pool.end()
  }
}

export function redactedArtifact(event) {
  return {
    event_id: event.event_id,
    endpoint_id: event.endpoint_id,
    occurred_at: event.occurred_at,
    decision: event.decision,
    redacted_text: event.redacted_text,
    policy_hash: event.policy_hash,
  }
}

export function artifactKey(event) {
  const digest = createHash('sha256').update(JSON.stringify(redactedArtifact(event))).digest('hex')
  return `themis-events/${String(event.occurred_at).slice(0, 10)}/${event.event_id}-${digest.slice(0, 16)}.json`
}

export class EvidenceArchive {
  constructor({ client, bucket, putObject, onError }) {
    this.client = client
    this.bucket = bucket
    this.putObject = putObject
    this.onError = onError
    this.queue = []
    this.active = 0
  }

  enqueue(event) {
    if (!event.redacted_text || this.queue.length >= 2048) return
    this.queue.push(event)
    this.pump()
  }

  pump() {
    while (this.active < 2 && this.queue.length) {
      const event = this.queue.shift()
      this.active += 1
      void this.putObject(this.client, {
        Bucket: this.bucket,
        Key: artifactKey(event),
        Body: JSON.stringify(redactedArtifact(event)),
        ContentType: 'application/json',
      }).catch((error) => { if (this.onError) this.onError(error) }).finally(() => {
        this.active -= 1
        this.pump()
      })
    }
  }

  async close() {
    while (this.active || this.queue.length) {
      await new Promise((resolve) => setTimeout(resolve, 10))
      this.pump()
    }
  }
}

export function createProductionStore(env = process.env) {
  if (!env.THEMIS_DATABASE_URL) return null
  const pool = new pg.Pool({
    connectionString: env.THEMIS_DATABASE_URL,
    max: 10,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
  })
  pool.on('error', () => console.error(JSON.stringify({ event: 'database_idle_connection_error' })))
  let archive
  if (env.THEMIS_S3_ENDPOINT) {
    for (const name of ['THEMIS_S3_BUCKET', 'THEMIS_S3_ACCESS_KEY', 'THEMIS_S3_SECRET_KEY']) {
      if (!env[name]) throw new Error(`${name} is required when THEMIS_S3_ENDPOINT is configured`)
    }
    const client = new S3Client({
      endpoint: env.THEMIS_S3_ENDPOINT,
      region: env.THEMIS_S3_REGION || 'us-east-1',
      forcePathStyle: true,
      credentials: { accessKeyId: env.THEMIS_S3_ACCESS_KEY, secretAccessKey: env.THEMIS_S3_SECRET_KEY },
    })
    archive = new EvidenceArchive({
      client,
      bucket: env.THEMIS_S3_BUCKET,
      putObject: (s3, input) => s3.send(new PutObjectCommand(input)),
      onError: () => console.error(JSON.stringify({ event: 'evidence_archive_failed' })),
    })
  }
  return new PersistentStore({ pool, archive })
}
