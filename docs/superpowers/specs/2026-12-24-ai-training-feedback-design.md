# Governed AI URL category feedback and offline dataset export

Date: 2026-12-24
Status: Approved design; implementation pending

## 1. Context

Themis Management currently supports host-only reviewed URL classifications. Pending entries can be edited and approved; approved operational entries can be revoked and resubmitted. Approval publishes a signed, monotonic reviewed-classification revision to the URL provider.

There is no separate registry for user corrections intended for AI training. A reviewed operational label must not be treated automatically as a training example, and training feedback must not silently change enforcement.

This design adds an independent Management-owned feedback registry with explicit dataset approval, audit history, revocation, and approved-only export. It does not add an AI inference or training job.

## 2. Goals

1. Let a user submit corrected or confirmed categories and a rationale for an existing reviewed URL entry.
2. Keep operational enforcement and training-dataset eligibility independent.
3. Require separate reviewer approval before feedback becomes exportable.
4. Preserve provenance, immutable decisions, audit history, and monotonic registry/export revisions.
5. Allow approved feedback to be revoked from future exports without deleting history.
6. Export only bounded, host-only, privacy-minimized records for governed offline evaluation or fine-tuning.
7. Deliver the feature through a Management-only change without agent, Browser Sensor, provider, or policy-schema changes.

## 3. Non-goals

- Automatic online training, adapter updates, or model deployment.
- AI inference, webpage fetching, or confidence generation.
- Automatic operational reclassification when feedback is submitted or approved.
- Direct editing of approved feedback records.
- Arbitrary URL submission, endpoint identity collection, browsing-history export, or raw webpage-content retention.
- A new training orchestration service or vLLM/Ollama integration.
- A four-eyes workflow with distinct reviewer identities; this release uses the existing `management-admin` identity and requires a separate approval action, not a different user account.

## 4. Selected architecture

Add two focused server modules and one focused React component:

- `management/server/ai_training_feedback.mjs` owns validation, state transitions, duplicate detection, audit, and export shaping.
- `management/server/ai_training_feedback_routes.mjs` owns the authenticated HTTP boundary.
- `management/src/AiTrainingFeedback.tsx` owns the console workflow under Settings → General, below Reviewed URL classifications.

The existing Management store persists the registry. Existing reviewed classifications, signed policy manifests, provider publication, and agent contracts remain unchanged.

```text
Reviewed URL entry
       │
       ▼
User selects entry and corrected/confirmed categories
       │
       ▼
Pending AI feedback candidate ── Reject ──► Rejected history
       │
       ▼
Separate dataset approval
       │
       ▼
Approved and export eligible ── Revoke ──► Revoked history
       │
       ▼
Authenticated approved-only offline dataset export
```

No arrow in this flow changes the reviewed operational entry or publishes a URL verdict.

## 5. Registry state and record contracts

The additive store property is `ai_training_feedback`:

```json
{
  "schema_version": 1,
  "revision": 0,
  "dataset_revision": 0,
  "entries": [],
  "audit": []
}
```

- `revision` advances on every submission, approval, rejection, and revocation.
- `dataset_revision` advances only when the approved export set changes: approval and revocation.
- Submission and rejection do not change `dataset_revision`.
- The state initializes lazily without rewriting existing reviewed classifications.

Each feedback entry contains:

```json
{
  "id": "tf-<uuid>",
  "schema_version": 1,
  "taxonomy_version": "themis-url-taxonomy-v1",
  "source_entry_id": "rv-<uuid>",
  "source_revision": 1,
  "host": "bet.hkjc.com",
  "previous_categories": ["gambling"],
  "corrected_categories": ["gambling"],
  "feedback_kind": "confirmation",
  "rationale": "Human-reviewed label confirmed for offline evaluation.",
  "status": "pending",
  "actor": "management-admin",
  "created_at": "<ISO timestamp>",
  "updated_at": "<ISO timestamp>",
  "created_revision": 1,
  "decision_revision": 0,
  "decision_actor": "",
  "decided_at": ""
}
```

Rules:

- `source_entry_id` must identify an existing reviewed URL entry; arbitrary destinations are not accepted.
- `host` and `previous_categories` are copied from that source entry at submission time.
- `source_revision` captures the source entry's operational revision and is not a live reference.
- `corrected_categories` uses the existing canonical reviewed-category validator.
- Previous and corrected categories are stored in lexicographic order for deterministic comparison without modifying the source entry.
- Set equality determines `feedback_kind`: identical previous and corrected categories produce `confirmation`; different categories produce `correction`.
- `rationale` is required after trimming, rejects NUL/CR/LF, and is limited to 500 characters and 2,000 UTF-8 bytes.
- User-supplied source, category, and rationale fields are immutable after submission; only status and decision metadata change through the allowed transitions. Correct a pending entry by rejecting and resubmitting it; correct an approved entry by revoking and resubmitting it.
- Status transitions are `pending → approved`, `pending → rejected`, and `approved → revoked` only.
- Approval, rejection, and revocation set `decision_revision`, `decision_actor`, and `decided_at` from the same mutation.

The registry retains at most 500 feedback entries and 1,500 audit records, allowing submission, approval, and revocation audit events for every entry. Capacity exhaustion fails without partial mutation.

## 6. Duplicate handling and audit

A duplicate is an existing `pending` or `approved` record with the same:

- `source_entry_id`;
- `source_revision`;
- canonical ordered `corrected_categories`; and
- normalized rationale.

Duplicates return HTTP 409 and do not advance either revision. Rejected or revoked history does not prevent a deliberate resubmission.

Each successful mutation appends:

```json
{
  "id": "<uuid>",
  "feedback_id": "tf-<uuid>",
  "host": "bet.hkjc.com",
  "action": "submitted",
  "actor": "management-admin",
  "from_status": "new",
  "to_status": "pending",
  "revision": 1,
  "dataset_revision": 0,
  "occurred_at": "<ISO timestamp>"
}
```

Audit actions are `submitted`, `approved`, `rejected`, and `revoked`. Audit entries are immutable. The list endpoint omits audit; the audit endpoint returns at most the most recent 500 records in reverse chronological order.

## 7. HTTP API

All routes use the existing Management administrator authentication boundary. Request bodies are limited to 32 KiB.

| Method | Route | Result |
|---|---|---|
| GET | `/api/ai-training-feedback` | Registry revisions and entries, without audit |
| POST | `/api/ai-training-feedback` | Submit a candidate; HTTP 201 |
| PATCH | `/api/ai-training-feedback/:id` | `approve`, `reject`, or `revoke`; HTTP 200 |
| GET | `/api/ai-training-feedback/audit` | Bounded reverse-chronological audit |
| GET | `/api/ai-training-feedback/export` | Approved-only offline dataset |

Submission input:

```json
{
  "source_entry_id": "rv-<uuid>",
  "corrected_categories": ["gambling"],
  "rationale": "Human-reviewed label confirmed for offline evaluation."
}
```

Decision input is `{"action":"approve"}`, `{"action":"reject"}`, or `{"action":"revoke"}`.

Errors use HTTP 400 for invalid input, 404 for missing source/feedback records, 409 for duplicates and invalid transitions, and 413 for registry or export capacity limits. Failed operations do not persist partial state.

## 8. Export contract and privacy

Export is generated on demand as `application/x-ndjson`. The first line is a header:

```json
{
  "record_type": "dataset_header",
  "schema_version": 1,
  "taxonomy_version": "themis-url-taxonomy-v1",
  "dataset_revision": 1,
  "exported_at": "<ISO timestamp>",
  "record_count": 1,
  "training_use": "offline_evaluation_or_fine_tuning_after_separate_governance"
}
```

Each subsequent line contains one approved record:

```json
{
  "record_type": "url_category_feedback",
  "feedback_id": "tf-<uuid>",
  "host": "bet.hkjc.com",
  "previous_categories": ["gambling"],
  "corrected_categories": ["gambling"],
  "feedback_kind": "confirmation",
  "rationale": "Human-reviewed label confirmed for offline evaluation.",
  "source_entry_id": "rv-<uuid>",
  "source_revision": 1,
  "approved_by": "management-admin",
  "approved_at": "<ISO timestamp>",
  "created_revision": 1,
  "decision_revision": 2
}
```

- Pending, rejected, and revoked entries are excluded.
- Export is ordered by `created_at` and then `feedback_id` for deterministic output within an unchanged registry.
- The serialized export is limited to 4 MiB; overflow returns HTTP 413 without a partial download.
- Export never contains endpoint IDs, usernames, IP addresses, paths, query strings, fragments, cookies, credentials, webpage bodies, or model prompts.
- Export does not enqueue training or notify a model service.

## 9. Console behavior

The Settings → General section includes:

1. A reviewed-entry selector showing host, operational status, and source revision.
2. The existing canonical category selector, initialized from the selected entry.
3. A required rationale field and **Submit AI feedback** action.
4. Registry and dataset revision indicators.
5. Pending, approved, rejected, and revoked feedback views.
6. **Approve for dataset** and **Reject** for pending entries.
7. **Revoke from dataset** for approved entries.
8. **Export approved dataset** for an authenticated on-demand NDJSON download.
9. Bounded audit history.

The console explicitly states that submission and dataset approval do not alter enforcement and do not start training. Operational correction remains in the existing Reviewed URL classifications controls.

Controls have accessible labels, keyboard-operable actions, disabled states while requests run, error alerts, and success status messages. Export is fetched on demand rather than embedded in page data.

## 10. Persistence and compatibility

- Existing stores initialize the registry with revisions 0 and empty entries/audit.
- Bootstrap responses and signed policies do not include feedback records.
- Reviewed URL revision, provider publication, and cache invalidation are untouched by feedback operations.
- Management restart must recover the exact registry state without duplicate audit or revision changes.
- Older Management images can be restored for service rollback; the additive registry is not required by old agent or provider code. Pre-deployment backup remains authoritative for any data-restoration decision.

## 11. Testing

### Server unit and route tests

- Submission copies host/source provenance and rejects arbitrary URLs.
- Correction and confirmation labels are distinguished.
- Blank, multiline, oversized, and non-canonical input fails without mutation.
- Duplicate pending/approved feedback returns 409 without revision changes.
- Pending feedback is absent from export.
- Approval advances registry/dataset revisions and emits audit.
- Rejection excludes feedback without advancing `dataset_revision`.
- Revocation removes approved feedback from export and advances both applicable revisions.
- Rejected/revoked history permits resubmission; approved/pending duplicates do not.
- Export contains no endpoint, path, query, credential, or raw-content fields.
- Registry and export capacity failures are bounded and atomic.
- Restart reconstruction preserves entries, revisions, and audit exactly.
- Reviewed operational state and provider publication remain byte-for-byte unchanged by feedback operations.

### UI and regression checks

- Static UI-contract tests cover selection, separate approval, revocation, export, and non-enforcement wording.
- TypeScript lint/build and the complete serial Management test suite pass.
- All four GitHub CI jobs pass before merge.

### Staging acceptance

Run submit → pending non-export → approve → export → revoke → excluded export → restart recovery. Confirm no reviewed verdict or provider source changes during any feedback operation.

## 12. Production rollout and rollback

1. Merge only after CI and staging acceptance pass.
2. Build and verify a Management image from the merged commit.
3. Back up current Management data, including reviewed `bet.hkjc.com` revision 1, signing keys, and deployment configuration.
4. Recreate only Management with the existing Compose chain, volumes, TLS, and tokens.
5. Verify health, existing policies, Browser Sensor metadata, provider sources, reviewed `bet.hkjc.com` publication, and the current endpoint heartbeat/SIC state.
6. Require the production feedback registry to start empty; do not automatically create training feedback for `bet.hkjc.com`.
7. Exercise read-only list/audit/export endpoints and console availability without submitting a production training candidate.

Rollback recreates only Management with its recorded prior image. Preserve all volumes and the additive registry data. Provider and endpoint rollback are not part of this feature rollout.

## 13. Success criteria

The feature is accepted when a user can submit corrected or confirmed categories with rationale, a separate reviewer can approve or reject it, approved records can be exported and revoked through audited actions, restarts preserve state, all sensitive/unapproved data is absent from export, and no operation changes operational URL enforcement or initiates automatic training.
