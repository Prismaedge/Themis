# Themis observability contracts

This directory defines the target event and metric contracts for the proposed Themis observability pipeline. The schemas, example, metric catalog, validation tool, and ClickHouse reference SQL are included. The central collector, PostgreSQL CDC connector, runtime instrumentation, and Management analytics API remain implementation work; this document does not claim they are already deployed.

## Design boundaries

- **PostgreSQL is the system of record** for committed events, policies, incidents, and Management state.
- **S3 stores redacted evidence artifacts** when explicitly enabled.
- **ClickHouse is an append-only analytics read model**, not a replacement for PostgreSQL or S3.
- **Prometheus stores low-cardinality operational time series.** Event, session, trace, span, and request identifiers are not metric labels.
- **OpenTelemetry carries correlated logs and traces.** Existing asynchronous evidence sinks and offline replay remain available; the collector is not a new single point of failure on the inspection hot path.
- **Raw content stays out of telemetry.** Never export raw prompts, matched secrets, URL paths or queries, request/response bodies, or analyzer response bodies. `redacted_text` is optional evidence only and is excluded from ClickHouse.

## Files

| Path | Purpose |
| --- | --- |
| `schemas/observability/v1/security-event.schema.json` | Versioned privacy-safe security-event contract |
| `schemas/observability/v1/activity.schema.json` | Normalized endpoint activity contract matching `ActivitySchemaV1` |
| `schemas/observability/v1/telemetry-metrics.schema.json` | Metric catalog and alert-rule contract |
| `observability/examples/security-event.example.json` | Valid example event with correlation metadata |
| `observability/examples/activity.example.json` | Valid browser-upload activity with metadata-only artifact evidence |
| `observability/metrics/themis-metrics.json` | Concrete metric names, types, units, labels, histograms, SLOs, and alerts |
| `observability/clickhouse/001_analytics.sql` | Event table, hourly rollups, retention, and example queries |
| `observability/tools/validate.mjs` | JSON Schema validation plus uniqueness and privacy checks |

## Security event v1

The target contract adds three fields to the existing evidence model:

- `schema_version`: always `themis.security_event.v1`.
- `correlation`: optional OpenTelemetry `trace_id`, `span_id`, and `request_id` fields inside one namespace.
- `decision.latency_ms`: synchronous inspection duration, excluding asynchronous evidence delivery.

The adapter should preserve the existing `event_id`, `endpoint_id`, `occurred_at`, `decision`, and `policy_hash` fields. Existing producers can be migrated by adding these fields without changing verdict behavior. `decision.redacted_text` is forbidden. Top-level `redacted_text` remains subject to the existing explicit `--include-redacted-content` policy and is never projected into analytics.

High-cardinality identifiers belong in the event contract:

- `event_id` for idempotent ingestion and deduplication.
- `decision.session_id` for session and conversation analysis.
- `correlation.trace_id` and `span_id` for telemetry correlation.
- `correlation.request_id` for gateway/Management correlation.

The security-event contract also accepts the newer `clipboard`, `usb`, `file`, `print`, and `desktop` transports. Optional `activity`, `browser_evidence`, `sensor`, `attachment`, and `policy_override` objects carry bounded metadata, digests, coverage, and reason codes only. The standalone activity schema mirrors the normalized `ActivitySchemaV1` channel and action enums; no raw source content is added to either contract.

## Operational metrics

The catalog in `observability/metrics/themis-metrics.json` defines 17 metrics covering:

- Inspection throughput and latency.
- Analyzer latency and failures.
- Evidence delivery attempts, latency, queue depth, drops, and replay age.
- Management ingestion, API latency, and persistence lag.
- PostgreSQL/S3/ClickHouse write and projection failures.
- Endpoint heartbeat freshness and policy application failures.

Label rules:

- Use bounded enumerations such as `transport`, `direction`, `verdict`, `sink`, `outcome`, and `failure_class`.
- Use `attribution_class` (`approved`, `shadow_ai`, or `unclassified`) instead of raw process identity in operational metrics.
- `endpoint_id` is permitted only as a bounded label with an explicit maximum of 10,000 values.
- Management HTTP metrics use route templates such as `/api/incidents/:id/resolve`, never raw paths.

Initial alerts cover queue growth, evidence drops, analyzer failure ratio, Management ingestion lag, stale endpoints, and ClickHouse projection lag. Tune thresholds using production traffic before enabling paging.

## ClickHouse projection

Project a committed `themis_events.payload` record into `themis.security_events` after the PostgreSQL transaction commits. Use an outbox or CDC connector with `event_id` as the idempotency key. Do not read directly from the asynchronous in-memory evidence queue.

`001_analytics.sql` creates:

- `themis.security_events`: a 90-day, monthly-partitioned event table ordered by endpoint, timestamp, and event ID.
- `themis.security_events_hourly`: hourly counts and latency sums by endpoint, provider, transport, verdict, and policy hash, retained for 400 days.
- `themis.security_events_hourly_mv`: a materialized view that updates the rollup from accepted event records.

The rollup deliberately excludes finding dimensions so multi-finding events are not double-counted. Query `finding_kinds` in the base table for finding-level analysis. Expose analytics through a Management read API; the React console must not connect directly to ClickHouse.

Recommended Management endpoints:

```text
GET /api/analytics/overview?window=24h|7d|30d|90d
GET /api/analytics/providers?window=7d|30d|90d
GET /api/analytics/endpoints/:id?window=7d|30d
GET /api/analytics/policies/:hash?window=7d|30d
```

Dashboard additions:

- 7/30/90-day Shadow AI and provider adoption trends.
- Endpoint coverage and heartbeat freshness.
- Block/redaction rates, top finding kinds, and policy-version comparisons.
- Incident volume and mean time to resolution.
- Inspection and evidence-delivery SLOs with drill-down links to correlated logs.

## Rollout

1. **Adopt contracts and instrument existing services.** Add schema versioning and correlation fields, expose the cataloged Go and Node.js metrics, and validate payload privacy.
2. **Enable operational backends.** Deploy the OpenTelemetry Collector, Prometheus/Grafana, and alert rules. Keep asynchronous sinks and offline replay enabled.
3. **Enable the production store and analytics projection.** Use PostgreSQL/S3, then connect committed events to ClickHouse through an outbox or CDC pipeline.
4. **Add the Management analytics API and dashboards.** Start with 24-hour parity, then add 7/30/90-day views.
5. **Harden operations.** Apply retention, tenant-aware authorization, audit logging, backfill/replay procedures, and alert tuning.

## Validate the contracts

Requires Node.js 22 or newer:

```sh
cd observability
npm ci
npm run validate
```

Validation checks both JSON instances against their schemas, rejects duplicate metric and alert names, and verifies that the executable ClickHouse schema contains no `redacted_text` column.
