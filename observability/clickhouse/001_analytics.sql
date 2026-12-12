-- Themis privacy-safe analytics read model.
-- Raw prompts, matched values, URL paths, request/response bodies and redacted_text
-- are intentionally absent. PostgreSQL remains the system of record.

CREATE DATABASE IF NOT EXISTS themis;

CREATE TABLE IF NOT EXISTS themis.security_events
{
    schema_version LowCardinalityString,
    event_id String,
    endpoint_id String,
    occurred_at DateTime64(3, 'UTC'),
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC'),
    trace_id FixedString(32) DEFAULT '',
    span_id FixedString(16) DEFAULT '',
    request_id String DEFAULT '',
    session_id String DEFAULT '',
    activity_id String DEFAULT '',
    endpoint_user String DEFAULT '',
    activity_channel LowCardinalityString DEFAULT '',
    policy_override_reason LowCardinalityString DEFAULT '',
    verdict LowCardinalityString,
    transport LowCardinalityString,
    direction LowCardinalityString,
    host String DEFAULT '',
    tool_method LowCardinalityString DEFAULT '',
    provider LowCardinalityString,
    channel LowCardinalityString,
    attribution_evidence LowCardinalityString,
    attribution_confidence Float32,
    shadow_ai Bool,
    finding_sources Array(LowCardinalityString),
    finding_kinds Array(LowCardinalityString),
    finding_severities Array(LowCardinalityString),
    finding_actions Array(LowCardinalityString),
    attack_techniques Array(String),
    latency_ms Float64 DEFAULT 0,
    policy_hash String,
    coverage_mediated Bool,
    content_inspected Bool,
    created_at DateTime64(3, 'UTC')
}
ENGINE = MergeTree
PARTITION BY toYYYYMM(occurred_at)
ORDER BY (endpoint_id, occurred_at, event_id)
TTL occurred_at + INTERVAL 90 DAY DELETE;

CREATE TABLE IF NOT EXISTS themis.security_events_hourly
{
    bucket_start DateTime('UTC'),
    endpoint_id String,
    provider LowCardinalityString,
    transport LowCardinalityString,
    verdict LowCardinalityString,
    policy_hash String,
    flows UInt64,
    blocked UInt64,
    redacted UInt64,
    shadow_ai_flows UInt64,
    latency_ms_sum Float64
}
ENGINE = SummingMergeTree
ORDER BY (bucket_start, endpoint_id, provider, transport, verdict, policy_hash)
TTL bucket_start + INTERVAL 400 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS themis.security_events_hourly_mv
TO themis.security_events_hourly
AS
SELECT
    toStartOfHour(occurred_at, 'UTC') AS bucket_start,
    endpoint_id,
    provider,
    transport,
    verdict,
    policy_hash,
    count() AS flows,
    countIf(verdict = 'block') AS blocked,
    countIf(verdict = 'redact') AS redacted,
    countIf(shadow_ai) AS shadow_ai_flows,
    sum(latency_ms) AS latency_ms_sum
FROM themis.security_events
GROUP BY
    bucket_start,
    endpoint_id,
    provider,
    transport,
    verdict,
    policy_hash;

-- Example: 30-day Shadow AI trend without scanning raw content.
-- SELECT
--     toDate(bucket_start) AS day,
--     provider,
--     sum(flows) AS flows,
--     sum(shadow_ai_flows) AS shadow_ai_flows
-- FROM themis.security_events_hourly
-- WHERE bucket_start >= now('UTC') - INTERVAL 30 DAY
-- GROUP BY day, provider
-- ORDER BY day, provider;

-- Example: hourly block/redaction rates and mean inspection latency.
-- SELECT
--     bucket_start,
--     sum(flows) AS flows,
--     sum(blocked) / greatest(sum(flows), 1) AS block_rate,
--     sum(redacted) / greatest(sum(flows), 1) AS redaction_rate,
--     sum(latency_ms_sum) / greatest(sum(flows), 1) AS mean_latency_ms
-- FROM themis.security_events_hourly
-- WHERE bucket_start >= now('UTC') - INTERVAL 7 DAY
-- GROUP BY bucket_start
-- ORDER BY bucket_start;
