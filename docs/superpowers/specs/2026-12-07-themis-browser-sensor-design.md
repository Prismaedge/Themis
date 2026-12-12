# Themis Browser Sensor: Observation-Only Vertical Slice

**Date:** 2026-12-07  
**Status:** Approved design; implementation not yet authorized  
**Owners:** Themis Endpoint, Management, and Browser Sensor

## 1. Goal

Build an independently developed Chrome/Edge browser sensor for Gemini and Microsoft Copilot that observes explicit prompt and file-upload activity, forwards bounded content through native messaging to the running Themis Endpoint, scans with the current in-process Pipelock policy, and correlates browser evidence with existing TLS-mediated evidence without producing duplicate primary incidents.

The pilot is non-blocking. A timeout, oversized input, cancelled stream, agent pause, malformed message, or unavailable agent must never hold or stop the browser action. It produces an explicit incomplete or unavailable observation instead. Existing TLS interception and mediation remain unchanged.

## 2. Scope

### Included

- Manifest V3 extension loaded as an unpacked local evaluation build in Chrome and Edge.
- Normal browser tabs on `gemini.google.com`, `copilot.com`, `copilot.microsoft.com`, and `copilot.cloud.microsoft`.
- Explicit paste, file-selection, drag/drop, and submit intent.
- Prompt inspection at submit; paste is an intent signal, not a second prompt incident.
- Original-file inspection after selection/drop. Each selected file has its own attempt, including multi-file selections.
- `themis-agent native-host`, a thin native-messaging forwarding shim.
- A required-authentication loopback observation route on the running endpoint.
- Bounded start/chunk/complete/abort processing with Pipelock scanning through the current mediator snapshot.
- Privacy-safe observation events, deterministic correlation, and existing Sessions primary/supporting-evidence presentation.
- Unit, integration, and local deterministic browser-fixture verification using synthetic content.

### Excluded

- Enforcement, redaction, delaying submission, or changing existing TLS behavior.
- Desktop AI applications, Edge sidebar, embedded WebViews, unknown AI sites, and generic DOM support claims.
- Presidio or Guardrail execution in this slice.
- A second Pipelock engine or a central-gateway ingestion path for raw browser content.
- Production installation, signed installer changes, automatic extension deployment, and live provider rollout.
- New Management pages, DLP Policy Bundle v2, or local Presidio packaging.

## 3. Selected Architecture

The selected boundary reuses the running Themis Endpoint’s existing `themis.Engine` and its in-process Pipelock scanner. This engine exists in both endpoint-local mediation and central-gateway deployments, so browser inspection does not require enabling a local TLS listener. Alternatives rejected for this slice are a standalone scanner in the native host, which duplicates memory and policy handling, and direct browser-to-central-gateway ingestion, which weakens privacy and offline behavior.

```text
Gemini / Copilot tab
  | explicit user action
  v
Provider page adapter
  | normalized action and prompt/File reference
  v
Extension service worker
  | attempt identity, bounded chunks, streaming SHA-256
  v
themis-agent native-host
  | authenticated loopback forwarding only
  v
Themis POST /v1/browser/observations
  | start -> chunk -> complete/abort
  v
Existing themis.Engine config/scanner
  | existing Pipelock and attachment inspection
  v
Privacy-safe observation event and correlation metadata
```

The content script observes explicit actions only. The extension service worker owns attempts and communicates with the native host because browser content scripts cannot call native messaging directly. The native host performs protocol validation and loopback forwarding; it does not initialize detection engines. The endpoint observation route delegates scanning to the existing engine. Prompt inspection uses its current text-inspection path. Attachment inspection reuses the same engine scanner with the established bounded attachment extraction and body-inspection helpers. No scanner is added to the native host and no local TLS listener is enabled.

This slice does not add a new policy-synchronization mechanism. It uses the engine’s currently loaded signed rule directory and active policy hash. Existing central-gateway and endpoint-local mediation policy behavior remains unchanged.

## 4. Browser Behavior

Provider adapters recognize only their declared tab origins and editor/upload controls. A conservative unsupported result is emitted when a required control cannot be identified; no generic whole-page scraping is used.

Prompt content is captured and scanned at submit. Paste updates the active editor attempt but does not create an independent prompt incident for identical content in the same attempt. Files are processed independently after selection or drop. A subsequent submit for the same attempt reuses its content identity and inspection result rather than rescanning or creating another incident.

The observation pipeline is asynchronous. Inspection may finish after the provider has already sent its request. The event records capture and completion timestamps so evaluation can distinguish pre-submit observation from post-submit completion. No claim of pre-submit prevention is made.

Only resumable attempt metadata is stored in `chrome.storage.session`: attempt ID, provider, artifact kind, safe media type, expected size, next chunk index, and final hash state. Raw prompts, file bytes, matched values, access tokens, full page URLs, local paths, and filenames are not persisted.

## 5. Native Messaging Contract

The native host name is `com.prismaedge.themis`. Its manifest points only to the installed `themis-agent.exe` and the pinned evaluation extension ID. The agent subcommand is:

```text
themis-agent native-host --listen 127.0.0.1:8765 --config "%LOCALAPPDATA%\Themis\browser-sensor.json"
```

The shim reads Chrome’s length-prefixed UTF-8 JSON messages from stdin and writes only protocol responses to stdout. Diagnostics go to the existing privacy-safe diagnostic logger, never stdout. Its HTTP transport disables proxies and external redirects and connects only to the configured loopback listener.

The observation route requires `THEMIS_API_TOKEN`. Missing server configuration returns `unavailable`; it never enables unauthenticated access. Chrome does not inherit the tray process environment, so the shim does not depend on that environment for its credential. The evaluation setup creates `browser-sensor.json` containing only the loopback address and the same local API token provisioned for the agent. It contains no Management, Firewall, Guardrail, Presidio, update, or gateway credential. The file is restricted to the interactive endpoint user and SYSTEM through the Windows ACL, and the setup verifies that restriction before enabling the shim. The token is not embedded in the extension or native-messaging manifest. Missing, unreadable, malformed, or incorrectly permissioned configuration returns `unavailable` without accepting content.

### Message Envelope

```json
{
  "schema_version": 1,
  "type": "start | chunk | complete | abort",
  "attempt_id": "uuid",
  "artifact_id": "uuid",
  "provider": "gemini | microsoft_copilot",
  "action": "paste | file_select | drop | submit",
  "artifact_kind": "prompt | attachment",
  "extension_version": "0.1.0",
  "media_type": "text/plain",
  "declared_size": 12345,
  "sequence": 0,
  "content_base64": "chunk messages only",
  "content_sha256": "complete messages only"
}
```

Unknown fields, invalid identifiers, invalid state transitions, excessive messages, and malformed Base64 are rejected. Each raw chunk is at most 256 KiB; its encoded JSON request remains below 1 MiB. Aggregated prompt content is capped at 1 MiB and each file at 25 MiB. The endpoint allows at most 32 active attempts, 512 MiB aggregate buffered content, and a 15-minute idle TTL, matching the established attachment resource envelope. Exceeding a limit returns an incomplete result and discards buffered attempt content.

The endpoint recomputes SHA-256 while receiving bytes. `complete` succeeds only when all ordered chunks are present exactly once, the received length equals the declared size, and the computed digest equals the declared digest. Duplicate complete requests with the same identity return the stored result; conflicting retries are rejected.

### Response Envelope

```json
{
  "schema_version": 1,
  "attempt_id": "uuid",
  "artifact_id": "uuid",
  "status": "observed | incomplete | unavailable",
  "reason_code": "ok | timeout | over_budget | cancelled | agent_paused | agent_unavailable | invalid_stream | digest_mismatch | unsupported"
}
```

There is no allow, warn, block, or redact instruction in this slice. Transport and validation failures do not interrupt the browser action.

## 6. Inspection and Evidence

The mediator performs one Pipelock scan using the active policy snapshot and audit/warn behavior. It does not call Presidio, Guardrail, or another analyzer. Original content is scanned even when a separate canonical fingerprint is calculated for correlation. Existing attachment extraction and coverage semantics are reused; PDF, OCR, unsupported binary, oversized, and malformed inputs retain their explicit incomplete or metadata-only states.

Raw chunks remain in memory and are discarded after inspection, abort, error, or TTL expiry. No raw attempt spool is written to disk. Logs and exported evidence contain no raw content, matched values, filenames, local paths, signed URLs, tokens, or full URLs.

A browser observation event uses the existing Themis event envelope with a privacy-safe `browser_sensor` source and a new optional `BrowserEvidence` structure on the decision. It contains:

- Attempt and artifact IDs.
- Provider, action, artifact kind, and extension version.
- Raw-file SHA-256 or canonical prompt fingerprint.
- Safe media type, size, inspection coverage, and reason code.
- Capture/completion timestamps and active policy hash.
- Correlation state: `pending`, `matched`, `unmatched`, or `ambiguous`.

The source Pipelock findings remain supporting evidence with detector-specific descriptions. Browser observation never changes an existing network verdict.

## 7. Correlation and Deduplication

Raw attachments use `SHA256(file bytes)`. Prompts use a domain-separated SHA-256 fingerprint of canonical UTF-8 text: Unicode NFC and CRLF/CR normalized to LF. Canonicalization is used only for correlation and never replaces the scanned text.

Network mediation calculates the same prompt fingerprint from its recovered outbound prompt text. Existing attachment SHA-256 evidence supplies the file identity. The correlation candidate key is:

```text
endpoint identity + provider + artifact kind + content identity
```

Attempt time is a bounded eligibility constraint, not proof of identity. A network event joins only when exactly one compatible browser attempt exists within the 15-minute correlation window. If multiple different attempts have the same key, the relationship is `ambiguous` and no automatic merge occurs. Different users, endpoints, providers, artifact kinds, or content remain separate.

A matched network event remains the primary session incident and receives the browser attempt as supporting evidence. An unmatched browser observation remains explicitly unmatched; it does not invent a provider conversation ID. Repeated events with the same attempt and artifact IDs are idempotent. Identical content intentionally submitted again is a new attempt and is not collapsed merely because its hash is unchanged.

Sessions uses the existing primary/supporting-evidence layout to show browser-sensor source, coverage, and correlation state. No new page is introduced.

## 8. Failure and Privacy Behavior

| Condition | Endpoint result | Browser behavior | Evidence behavior |
|---|---|---|---|
| Complete valid inspection | `observed` | Continue | Sanitized findings and full coverage |
| Prompt/file exceeds budget | `incomplete/over_budget` | Continue | Metadata-only; buffered bytes discarded |
| Timeout or cancellation | `incomplete/timeout` or `incomplete/cancelled` | Continue | Partial state, never clean |
| Agent paused/unavailable | `unavailable` | Continue | Explicit sensor-unavailable state |
| Digest/order/replay conflict | `incomplete/invalid_stream` | Continue | No full-inspection claim |
| Unsupported format | `incomplete/unsupported` | Continue | Explicit unsupported coverage |
| Missing/invalid credentials | `unavailable` | Continue | No content accepted or logged |
| Repeated identical completion | Stored result returned | Continue | Idempotent; no duplicate event |

## 9. Verification Strategy

Implementation follows test-driven development: failing tests precede each production change.

### Extension tests

- Only declared providers and explicit actions are captured; no keystroke listener exists.
- Paste does not create a second incident for the same submit attempt.
- Single and multi-file selection create independent attempts.
- Chunk boundaries, Base64 encoding, streaming hashes, and Unicode canonicalization match Go test vectors.
- Abort, retry, duplicate completion, oversize input, cancellation, and service-worker recovery preserve truthful state.
- Raw content is never written to storage or diagnostic logs.

### Native-host and endpoint tests

- Native framing rejects truncated, oversized, malformed, and non-JSON messages.
- Stdout contains protocol messages only.
- Loopback-only transport, required bearer authentication, strict JSON, and request limits are enforced.
- Native-host configuration contains only the local API token, rejects excessive permissions, and never exposes Management credentials.
- Start/chunk/complete/abort transitions reject gaps, overlap, conflicting retries, and digest mismatch.
- Attempt capacity, aggregate memory, expiry, and cleanup are enforced.
- Both central-gateway and endpoint-local mediation configurations use the existing engine scanner without starting another scanner or TLS listener.
- Existing policy synchronization remains unchanged, observations carry the active engine policy hash, and no source text enters logs.

### Correlation and Management tests

- Exact prompt/file matches join one network primary event.
- Different provider, endpoint, user, artifact kind, or content never joins.
- Repeated identical attempts are marked ambiguous when no unique candidate exists.
- Duplicate delivery is idempotent and changed prompts remain unmatched.
- Sessions presents browser evidence as supporting evidence with a visible reason and coverage state.

### Local browser evaluation

Load the unpacked extension into Chrome and Edge against deterministic Gemini and Copilot DOM fixtures. Use synthetic prompts and files only. Run joint browser/TLS observations for the same action and verify one correlated session, no duplicate primary incident, correct hash equality, and truthful unmatched/incomplete states. Compare behavior with the extension disabled and with network mediation independently unavailable.

## 10. Acceptance Criteria

The vertical slice is complete only when:

1. The extension and native host pass their unit and integration tests on the supported local toolchain.
2. A synthetic prompt and a synthetic file inspected through both layers produce one correlated session with no duplicate primary incident.
3. Incomplete, unavailable, oversized, cancelled, and unsupported paths never block the browser action and never claim full inspection.
4. No raw content, sensitive values, local paths, tokens, or full URLs appear in extension storage, native-host output, endpoint logs, or Management evidence.
5. Existing TLS mediation and its tests remain unchanged in behavior.
6. Chrome and Edge fixture runs demonstrate the declared provider paths without implying desktop or generic-site support.

Live Gemini/Copilot verification, production packaging and installation, and any future enforcement require a separate approval after these gates pass.
