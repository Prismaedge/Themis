# AI URL Workspace Design

**Status:** APPROVED for implementation planning; no UI implementation or production enablement is authorized by this document alone.

**Date:** 2026-12-30

**Repository baseline:** `main` at `5da884af573a536579862dc3f6ee3489346cf513`.

## 1. Purpose

Create one operational home for URL classification by moving AI URL Review out of Policy into a standalone navigation destination immediately before Settings. Consolidate processing, reviewed labels, provider/feed configuration, and AI feedback without duplicating component ownership or changing security behavior.

The design is a Management information-architecture change. It does not resolve the current vLLM/evidence connectivity blockers or enable candidate collection.

## 2. Verified context

- The isolated vLLM `/v1/models` endpoint reports `Qwen/Qwen3-4B-Instruct-2507`.
- That container remains unhealthy, uses HTTP, has no published port, and is attached only to an isolated evaluation network.
- Management has no production model/evidence endpoint or token configuration.
- Evidence TLS still requires a `url-evidence` SAN and UID `100` key-read access.
- Production collection and worker gates remain `"0"`; no AI candidates/jobs have been created.

These runtime issues require separate remediation and acceptance. They are not hidden by the workspace UI.

## 3. Navigation and ownership

Render a standalone **AI URL Review** navigation item after **Extensions** and before the **Settings** group. Remove it from the Policy navigation array. Access Control, Secure Browsing, and Data Loss Prevention remain in Policy.

Each existing component has exactly one owner:

| Function | New owner | Previous owner |
| --- | --- | --- |
| Unknown candidates, jobs, suggestions, review actions | AI URL Review → Processing | Policy → AI URL Review |
| Manual/reviewed labels, publication, revocation, CSV/audit | AI URL Review → Reviewed labels | Settings → General |
| SIC relay, endpoint cache, UT1/phishing feeds | AI URL Review → Provider & feeds | Settings → General |
| AI feedback, offline dataset approval/export/audit | AI URL Review → AI feedback | Settings → General |
| Guardrail model settings | Settings → General | Unchanged |
| Presidio, sensors, Browser Sensor, core policies | Settings → General | Unchanged |

Do not mount the same component in General and AI URL Review. Moving, rather than duplicating, prevents divergent drafts and repeated mutating actions.

## 4. Workspace sections

### 4.1 Processing

Preserve the current candidate/job/review behavior:

- Verified-unknown explanation and provider-unknown versus AI-job distinction.
- Candidate, job, fetch, model, attempt, error, suggestion, review, and publication pill states.
- Host filtering and processing-state refresh.
- Suggestion review drawer with category corrections and rationale.
- Approval-only publication; rejection, abstention, and failure never publish.

Add a compact read-only runtime summary showing:

- Collection enabled/disabled and allowlisted endpoint count.
- Worker enabled/disabled and queue/worker counts.
- Evidence disabled/ready/unavailable.
- Model configured/not configured, model identifier when configured, and endpoint protocol only when valid.
- No endpoint URL, token, certificate key, cookie, or authorization value.

### 4.2 Reviewed labels

Mount `ReviewedUrlClassifications` unchanged in behavior. Preserve manual submission, pending edits, approval, rejection, revocation, provider reconciliation, atomic CSV import, publication status, and audit history.

AI-approved entries continue to use the existing reviewed workflow and `approved_ai` provenance.

### 4.3 Provider & feeds

Mount `UrlVerdictSettings` with the existing `urlVerdictSettings` value and `updateUrlVerdict` callback from `App`. Preserve provider relay, cache retention/staleness, feed update configuration, source status, and reload/save behavior.

This section configures the deterministic provider. It must not be presented as vLLM or evidence-service configuration.

### 4.4 AI feedback

Mount `AiTrainingFeedback` unchanged in behavior. Preserve corrected/confirmed categories, required rationale, independent dataset review, revocation, export, and audit.

The UI continues to state that feedback does not change enforcement and dataset approval does not start training.

## 5. Component structure

### `management/src/AIUrlProcessing.tsx`

Create by extracting the current processing implementation from `AIUrlReview.tsx` and exporting `AIUrlProcessing`. Keep its existing candidate/job API calls, local review state, filtering, and drawer behavior intact.

### `management/src/AIUrlReview.tsx`

Make this the workspace shell. It owns:

- Active section identity: `processing | reviewed | provider | feedback`.
- Accessible tab and keyboard state.
- Read-only runtime-status loading/error state.
- Rendering each owned panel exactly once.

Props (`UrlVerdictSettingsDto` is the type-only alias of the existing settings DTO):

```ts
{
  urlVerdictSettings: UrlVerdictSettingsDto
  onUpdateUrlVerdict: (patch: Partial<Pick<UrlVerdictSettingsDto, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale'>>) => Promise<void>
}
```

### `management/src/Settings.tsx`

Remove `UrlVerdictSettings`, `ReviewedUrlClassifications`, and `AiTrainingFeedback` imports/instances and their now-unused props. Keep all other settings and core policy behavior unchanged.

### `management/src/App.tsx`

- Remove AI URL Review from `policyNavigation`.
- Add a standalone navigation descriptor and render it after Extensions and before Settings.
- Pass `data.url_verdict_settings` and `updateUrlVerdict` to `AIUrlReview`.
- Stop passing URL-verdict props to `GeneralSettings`; retain the callback for the new workspace.

## 6. Accessible tabs and state preservation

Use a `tablist` with four tabs:

- `Processing`
- `Reviewed labels`
- `Provider & feeds`
- `AI feedback`

Each tab has an ID, `aria-selected`, `aria-controls`, and roving `tabIndex`. Left/right arrow keys move focus and selection; Home/End select the first/last tab. Each panel uses `tabpanel`, `aria-labelledby`, and `hidden` when inactive.

Mount each panel once and hide inactive panels rather than unmounting them. This preserves unsaved local drafts when switching sections. Hidden panels are not visible or keyboard-focusable. Initial data loads remain bounded to the existing per-component request sets and do not poll continuously.

## 7. Read-only runtime status API

Add authenticated:

```text
GET /api/url-classification/status
```

Response:

```json
{
  "collection": {"enabled": false, "allowlisted_endpoints": 0},
  "worker": {"enabled": false},
  "evidence": {"enabled": false, "status": "disabled"},
  "model": {"configured": false, "model_version": "", "endpoint_protocol": ""},
  "jobs": {"pending": 0, "fetching": 0, "analyzing": 0, "suggested": 0, "abstained": 0, "failed": 0, "cancelled": 0, "approved": 0, "rejected": 0}
}
```

Model configuration is true only when the URL, model ID, and 16–256-character token are present and the URL satisfies the gateway transport rule. Return only the model ID and parsed protocol; never return the URL, credentials, or error bodies. Invalid configured URLs produce `configured=false` and an empty protocol.

Reuse Management's existing runtime broker/evidence status without starting work. The status route itself must not create candidates/jobs or perform network inference.

## 8. Error and refresh behavior

- Runtime-status failure shows a bounded error in Processing while leaving candidate/job controls usable.
- Existing component-local errors/notices remain within their panels.
- Refresh remains manual; no new periodic polling is introduced.
- Switching tabs does not submit forms, approve suggestions, publish labels, or change gates.
- No write API for vLLM/evidence configuration is added.

## 9. Tests and acceptance

Add/update source-contract and API tests to prove:

- AI URL Review is standalone after Extensions and before Settings.
- All four tabs and accessible relationships exist.
- Each moved component appears exactly once in the workspace and no longer appears in General.
- Existing reviewed/provider/feedback test expectations point to the new owner.
- Runtime status contains no URL, token, authorization, or private-key field/value.
- Status requests create zero candidates/jobs and perform no inference.
- Existing candidate, publication, review, provider, and feedback suites remain green.

Run:

```bash
node --test --test-concurrency=1 management/server/url_candidate_scope.test.mjs management/server/url_candidate_routes.test.mjs management/server/url_classification_routes.test.mjs management/server/url_classification_pipeline.test.mjs
node --test management/tests/*.test.mjs
npm --prefix management run lint
npm --prefix management run build
```

Acceptance requires all commands to exit 0, successful keyboard navigation, preserved drafts when switching tabs, and no change to operational URL verdicts.

## 10. Non-goals and rollout boundary

- No vLLM container restart, network attachment, TLS termination, certificate issuance, ACL change, or secret editing.
- No new model/evidence configuration write forms.
- No production AI gate enablement or automatic publication.
- No movement of Guardrail semantic-analysis settings into URL Review.
- No duplicate General/workspace component instances.
- No production deployment without separate owner approval after implementation verification.
