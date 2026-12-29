# Asynchronous URL Label Enrichment for Mediated Events

Date: 2026-12-29
Status: Approved design; implementation plan follows specification review

## 1. Problem and goal

Browser Sensor navigation events can contain `decision.destination_categories`, but mediated web/API events commonly contain no URL category evidence. The Events table and event drawer consequently display a missing-label state even when the trusted URL verdict provider can classify the hostname.

Add asynchronous, observability-only category enrichment for new mediated events and eligible events in the latest 200-event Management bootstrap window. Preserve the original event ID, verdict, findings, and decision. Never delay an endpoint decision or Management ingestion response for enrichment.

A lookup may legitimately return `unknown`; enrichment exposes that verified result rather than inventing a more specific category.

## 2. Selected approach

Use a bounded worker inside Themis Management. This supports all event producers and recent backfill without agent or Browser Sensor upgrades.

Alternatives considered:

- Endpoint producer enrichment was rejected for this iteration because it requires agent rollout, producer-specific work, and duplicate-event merging and cannot immediately backfill Management history.
- Synchronous ingestion/decision lookup was rejected because it adds latency and failure coupling contrary to the asynchronous requirement.

## 3. Scope

Eligible records have:

- A stable `event_id` and valid normalized `decision.host`.
- `decision.coverage.mediated === true`.
- No original `decision.destination_categories` entries.
- No already terminal enrichment result for the same provider revision/input.

The initial backfill examines only the latest 200 events returned by Management bootstrap. New eligible events are scheduled after ingestion. Backfill and new-event processing share the same idempotency and queue limits.

Out of scope:

- Allow/Block changes or retrospective enforcement.
- Full URL paths, queries, fragments, credentials, prompts, event bodies, or webpage retrieval.
- Automatic AI classification or entry into the proposed verified-unknown AI candidate queue.
- Agent, Browser Sensor, or provider contract changes.
- Guaranteeing a category more specific than the trusted provider returns.

## 4. Data contract

Add an optional top-level `url_label` object to the event representation. Do not modify `decision.destination_categories` or any other original decision field.

```json
{
  "schema_version": "themis.url_label_enrichment.v1",
  "status": "pending",
  "categories": [],
  "provider": "",
  "provider_version": "",
  "source": "management_async_enrichment",
  "requested_at": "RFC3339",
  "observed_at": "",
  "completed_at": "",
  "attempts": 0,
  "error_class": ""
}
```

States:

- `pending`: eligible work is queued or running.
- `classified`: provider returned one or more categories other than only `unknown`; categories and provider identity are present.
- `unknown`: provider returned a validated `unknown` verdict; categories contain `unknown`.
- `unavailable`: bounded retries ended or relay/provider configuration is unavailable; `error_class` is bounded.
- `not_applicable`: host is invalid, non-public, or otherwise outside the host-only public classification scope.

Successful completion also records `observed_at` from the provider verdict when available, `completed_at`, `expires_at`, provider version, and categories. No raw provider response body is retained.

The original `decision` is deep-compared in tests and must remain byte-for-byte unchanged. Event updates use the same event ID and normal persistence/upsert path; no duplicate event is created.

## 5. Management worker

Create `management/server/url_label_enrichment.mjs` with an independently testable broker.

Interfaces:

- `reconcile(store)` schedules eligible new/recent records idempotently.
- `run()` drains pending work with bounded concurrency.
- `status()` returns queue/result counts without evidence content.
- `close()` stops new scheduling and allows in-flight bounded work to finish for shutdown tests.

Worker behavior:

- Concurrency 2; maximum 1,000 pending records.
- At most three provider attempts per event.
- Each lookup uses the existing validated Management relay and a 5-second timeout.
- Transient failures use bounded one-minute then five-minute backoff.
- Invalid hosts and non-retryable validation failures become `not_applicable` or terminal `unavailable` without retries.
- Only one active job per event ID; terminal success is not recomputed unless an explicit operator reconcile changes the enrichment revision.
- Restart reconciliation resumes persisted `pending` records and does not duplicate terminal updates.

## 6. Persistence and event flow

On new ingestion or startup backfill:

1. Mark eligible events `url_label.status=pending` with `requested_at` and zero attempts.
2. Persist the pending update through the existing event upsert path.
3. Return ingestion/bootstrap responses without waiting for the provider.
4. Run the host-only lookup asynchronously.
5. Replace the same event's enrichment group with its terminal result.
6. Queue the updated event explicitly in `pendingEvents`, because updating an existing event does not increase `lastEventCount`.
7. Increment projection/bootstrap revisions so the next refresh observes the result.

Postgres continues to upsert `themis_events.payload`; JSONL deployments append the updated version for restart recovery. Existing redacted artifact content remains unchanged because enrichment does not modify the decision or redacted text.

Provider workload is bounded by queue capacity, concurrency, attempts, and the 200-event backfill window. Persistence failure leaves work pending for bounded recovery and never changes the original decision.

## 7. Host minimization and privacy

- Normalize and validate `decision.host` using existing URL/host rules.
- Query only `https://<normalized-host>/` through the existing host-scope provider relay.
- Never send event paths, queries, fragments, `redacted_text`, findings descriptions, prompts, cookies, authorization headers, endpoint users, or IP addresses.
- Skip IP literals and non-public/local destinations with `not_applicable`.
- Logs and status expose only event IDs, states, attempts, and bounded error classes.
- Management-originated enrichment is explicitly marked `management_async_enrichment` and is excluded from the proposed endpoint-originated verified-unknown AI candidate recorder.

## 8. Console projection

Update `management/src/types.ts`, `eventAvailability.ts`, and `browserEventMetadata.ts` with one shared category-selection rule:

1. Original `decision.destination_categories`, when present.
2. Completed asynchronous `url_label.categories`, when present.
3. Explicit pending, unavailable, not-applicable, or legacy missing state.

The Events table, search/filter text, CSV export, and drawer use the same selected categories and labels. The drawer additionally displays asynchronous provider/source and completion time.

User-facing states:

- Category IDs/labels for `classified`.
- `Unknown — classification evidence insufficient` for `unknown`.
- `URL label lookup pending` for `pending`.
- `URL label provider unavailable` for `unavailable`.
- `Not applicable for this destination` for `not_applicable`.
- `Not collected for mediated web/API flow` for an eligible legacy event before it is scheduled.
- `Not recorded in this event` only for genuinely unsupported/legacy records outside the enrichment contract.

## 9. Configuration and operations

The worker runs only when the existing URL verdict relay is enabled. Add an environment kill switch:

```text
THEMIS_URL_LABEL_ENRICHMENT_ENABLED=0
```

Default deployment may enable bounded asynchronous enrichment after health validation. Disabling it stops new scheduling and leaves original events/decisions unchanged. Existing terminal labels remain visible.

Expose bounded status through Management health/status projections: pending count, active count, terminal result counts, and last error class. No provider token or raw response is exposed.

## 10. Failure handling

- Provider timeout/unavailable: retry within the three-attempt budget, then `unavailable`.
- Relay disabled/misconfigured: terminal `unavailable` with `relay_disabled` or `provider_unavailable`; no busy loop.
- Invalid/non-public host: `not_applicable` without provider traffic.
- Process restart: persisted pending records resume idempotently.
- Persistence failure: retain pending work and original decision; do not report a terminal result that was not saved.
- Duplicate event ingestion/correlation merge: preserve the terminal enrichment group unless the original producer later supplies its own `destination_categories`, which take precedence.

## 11. Tests and acceptance

### Unit

- Eligibility, public-host validation, recent-window bounds, idempotency, and queue cap.
- Original decision deep equality for pending, classified, unknown, unavailable, and not-applicable transitions.
- Concurrency, timeout, backoff, attempts, restart recovery, and no duplicate event IDs.
- Host-only request input and forbidden-field absence.

### Integration

- Mediated event ingestion returns before a deferred provider lookup completes.
- Subsequent bootstrap returns the same event with provider/category metadata.
- Postgres/JSONL upsert recovery preserves the terminal enrichment after restart.
- Duplicate ingestion and browser correlation do not erase enrichment.
- Relay failure does not change the original verdict or ingestion result.

### UI/schema

- v1/v2 schemas accept the optional enrichment group and reject unsafe fields.
- Table, CSV, filters, and drawer agree for original, enriched, pending, unknown, unavailable, and legacy states.
- The existing real Browser Sensor `adult_content` event continues to use original producer categories.

### Production acceptance

- Disabled deployment preserves current behavior.
- Enabled canary schedules a synthetic mediated public-host event and returns ingestion before lookup completion.
- The same event later displays its provider result without a duplicate or decision change.
- Recent backfill remains within the 200-event window and provider workload bounds.
- Existing Outlook, Adult Content Block, safe-search, and rule-name behavior remains green.

## 12. Delivery boundary

Implement Management worker, persistence integration, schemas, shared UI projection, and tests in one focused release. No AI URL-classification worker, automatic publication, agent change, or Browser Sensor change is included. Production deployment and recent-backfill enablement require separate explicit approval after tests and a local integration run pass.
