# Themis Managed Browser Installation and Upload Enforcement Design

**Date:** 2026-12-08

**Status:** Revised with explicit file-format coverage; pending user approval

## Objective

Deliver one Windows 11 browser-sensor capability that:

1. Installs with the Themis Endpoint agent without requiring the user to load an unpacked extension manually.
2. Inspects Gemini and Microsoft Copilot file uploads and supports audit and block actions.
3. Uses one extension package for Google Chrome and Microsoft Edge.
4. Gives administrators an explicit choice between fail-open and fail-closed handling when inspection is unsupported or unavailable.

The implementation must preserve existing prompt inspection, native-messaging authentication, endpoint identity, and observation-only AI Guardrail behavior.

## Non-goals and coverage boundary

This change covers supported Gemini and Copilot web interfaces in Chrome and Edge. It does not implement desktop-application kernel drivers, USB control, clipboard monitoring, screenshots, keylogging, print control, or generic website DLP.

Desktop applications that honor Windows proxy settings can use the existing Themis gateway. Applications that bypass the proxy require a separate Windows Filtering Platform callout-driver project. File-system audit can use `FileSystemWatcher`; reliable pre-copy or pre-sync blocking requires a separate file-system minifilter project. Those drivers require independent signing, compatibility, and rollout specifications and are not part of this implementation.

Strac's manager/processor/detector separation and Audit/Warn/Block/Off rollout model are architectural references only. Themis does not depend on Strac code, APIs, credentials, or services.

## Supported upload formats and inspection coverage

The upload gate explicitly supports these file families and extensions:

| Family | Extensions | Inspection content |
| --- | --- | --- |
| Microsoft Word | `.doc`, `.docx` | Document body, tables, comments, headers, footers, and searchable metadata |
| Microsoft Excel | `.xls`, `.xlsx` | Workbook cells, formulas with embedded values, worksheet names, and searchable metadata |
| Microsoft PowerPoint | `.ppt`, `.pptx` | Slide text, tables, speaker notes, and searchable metadata |
| PDF | `.pdf` | Extractable document text and searchable metadata |
| Plain text | `.txt` | Complete bounded text content |
| CSV | `.csv` | Cell content, column names, row structure, and structured sensitive-data evidence |

Every listed extension is in scope for both audit and block policies. A parser failure, encrypted/password-protected file, corrupt container, truncated download, or partially extracted document is marked `incomplete` or `unsupported` and follows the configured `inspection_failure_mode`; it is never represented as clean.

Image-only PDFs and images embedded inside Office documents do not receive OCR in this change. If extractable text is absent, the outcome is `unsupported` rather than clean. OCR can be evaluated separately without changing the upload-gate contract.

## Architecture

The implementation has three independently testable components:

1. **Management extension packager and policy API** — produces the signed browser package, exposes only the required public download endpoints, and distributes signed browser-sensor settings.
2. **Windows installer/native-host integration** — installs the managed browser policy and authenticates the native host for the exact packaged extension identity.
3. **Browser upload gate** — stages file actions before provider handlers run, obtains an agent verdict, and replays only allowed or explicitly fail-open actions.

A future desktop adapter consumes the same policy and inspection boundary without sharing browser UI assumptions.

## Management extension packaging

Management creates a CRX v3 package and update manifest at startup and whenever the extension source version changes.

A dedicated RSA key pair is generated once per Management deployment. The private key is stored in the Management data directory with mode `0600`; the public key is embedded in the CRX. The extension ID is derived from the public key, so identity remains stable across restarts and upgrades. The private key is never included in logs, source control, installers, extension metadata, or public download responses.

The package includes only the production Manifest V3 content and has no Management token, local API token, provider cookies, or matched content.

Public routes are limited to:

- `GET /browser-sensor/manifest.xml`
- `GET /browser-sensor/themis-browser-sensor.crx`

These routes serve only the extension manifest and package. Existing authenticated Management, API, and other download routes remain unchanged.

Authenticated installers retrieve metadata containing the extension ID, package version, SHA-256 digest, and minimum compatible agent version. Metadata does not contain the signing private key.

## Installer and native-host integration

The Windows installer performs these steps after existing agent configuration succeeds:

1. Authenticate to Management and validate the extension metadata and package digest.
2. Copy the native host to the user-accessible `%LOCALAPPDATA%\Themis` directory.
3. Write the loopback-only browser-sensor configuration with the existing local API token handling; no Management token is copied into extension configuration.
4. Register the Chrome and Edge native-messaging hosts with the exact `chrome-extension://<id>/` origin.
5. Add `<extension-id>;<management-manifest-url>` to the current user's Chrome and Edge `ExtensionInstallForcelist` policies.

The installer does not restart or close existing browsers. The managed package installs on the next browser launch. Failure to configure the browser sensor is logged without weakening or removing an already working agent. Existing native-host registration and browser policy are preserved until their replacements have been validated.

Uninstallation removes only the Themis native-host and force-list values that match the installed extension identity. Other extensions and browser policies remain unchanged.

## Browser policy and failure modes

Management adds a browser-sensor setting named `inspection_failure_mode` with these values:

- `fail_open` — default; replay or continue the browser action after an explicit audit warning when inspection is unsupported, incomplete, unavailable, paused, or timed out.
- `fail_closed` — block the browser action in those cases.

The setting affects only attachments whose active policy action is `block`. Audit mode never blocks. A `redact` browser-policy action remains an explicit audit warning because browser upload redaction is not implemented in this change.

The browser completion response includes a normalized `verdict` of `allow` or `block`, plus the existing status and reason code. A confirmed-violation block verdict requires a confirmed finding and an active block policy. A failure-mode block instead uses an explicit unavailable or unsupported reason code. Unavailable, incomplete, or unsupported inspection is never represented as a confirmed violation.

Prompt-only inspection remains observation-only in this change. The enforcement gate applies to file selection and drag/drop uploads.

## Upload data flow

### Initial capture

- File-selection changes and drag/drop events are intercepted in the capture phase, before provider handlers receive them.
- The gate prevents default propagation and clears the provider-visible input while retaining immutable `File` objects in memory.
- Raw bytes are streamed through the existing bounded native-messaging chunks. No raw content is written to browser storage, logs, Management metadata, or native-host diagnostics.

### Allow

- The original files are restored with `DataTransfer`, and the original action is replayed with an internal replay marker.
- The replay marker prevents a second inspection attempt or duplicate evidence for the same user action.
- A prompt submitted while attachment inspection is pending is held with an accessible inspection indicator instead of sending an incomplete prompt/attachment combination.

### Confirmed block

- The provider-visible input remains empty.
- The action is not replayed and no provider upload is initiated by the extension.
- An inline accessible warning identifies the file name and policy action without exposing matched values or file contents.

### Fail-open and fail-closed

- Unsupported file types, partial coverage, native-host disconnection, agent pause, analyzer unavailability, and timeout all follow the configured `inspection_failure_mode`.
- Fail-open restores/replays the action and emits an explicit warning event.
- Fail-closed leaves the input empty and does not replay.
- Every outcome includes a reason code; an unavailable agent is never mislabeled as a clean inspection.

## Components and interfaces

### Management

- `browser_sensor_package.mjs` owns RSA key persistence, CRX creation, package digest, extension ID, and update-manifest generation.
- `browser_sensor_settings.mjs` owns validation and persistence of `inspection_failure_mode` and signed-policy integration.
- Management routes expose only the two public package files and the authenticated metadata/settings interfaces.

### Agent

- Existing browser-attempt streaming and sanitized evidence are reused.
- A focused policy mapper converts the active signed attachment policy into the completion verdict.
- Existing Pipelock/Presidio/Guardrail roles and correlation behavior are not duplicated or bypassed.

### Browser extension

- `provider-adapters.js` owns capture-phase file staging, prompt gating, safe replay, and listener cleanup.
- `capture-events.js` owns file-inspection lifecycle and normalized outcomes.
- `service-worker.js` owns native communication and verdict handling without retaining file content after completion.
- Native-host registration accepts the packaged extension ID and retains its current exact-origin restriction.

### Installer

- The existing Windows installer packages the metadata client, native-host registration, and browser policy configuration.
- The production extension package is supplied by Management rather than by an unpacked source-tree dependency.

## Testing and acceptance

### Unit and component tests

- CRX identity, digest, manifest, and restart stability; private-key exclusion.
- Public package routes versus authenticated Management/download routes.
- Failure-mode validation, persistence, and signed-policy distribution.
- Agent verdict mapping for audit, block, unsupported, incomplete, paused, and unavailable outcomes.
- Capture-phase staging, block, fail-open replay, fail-closed suppression, prompt gating, listener cleanup, and replay de-duplication.
- Installer registry origin and native-host configuration; uninstall preserves unrelated policies.

### Deterministic browser tests

Extend the existing isolated fixture to run both Chrome and Edge:

- Every listed Word, Excel, PowerPoint, PDF, TXT, and CSV extension receives benign and synthetic-sensitive fixtures under both audit and block policies.
- Benign file upload replays exactly once; confirmed sensitive content cannot reach the provider under block policy.
- A valid text-bearing PDF is inspected and enforced like the other supported formats.
- Image-only PDFs, encrypted files, corrupt containers, and truncated content follow each configured failure mode.
- Native-host outage follows each configured failure mode.
- Prompt submission during inspection is held.
- Replay does not duplicate observations.
- The packaged extension installs from the Management update manifest with no manual unpacked load.

Tests use synthetic content and isolated browser profiles. They never close or restart the user's normal browser.

### Production acceptance

- Verify Chrome and Edge managed installation and native-host health.
- Verify a benign upload is allowed and a synthetic sensitive upload is blocked under block policy.
- Verify audit mode remains observation-only.
- Verify fail-open and fail-closed behavior using the Management setting.
- Verify no raw content, access tokens, signing keys, or matched values appear in extension state, agent logs, Management events, or public package responses.

## Rollback and recovery

- Existing agent, browser policy, and native-host settings are backed up before replacement.
- A failed agent update restores the previous signed binary and configuration.
- A failed managed-extension rollout removes only the new Themis force-list entry and restores the prior native-host registration.
- The existing Management event store, Supabase configuration, semantic services, and browser sessions are not removed during rollback.
- Any provider-specific replay incompatibility stops at fail-open/fail-closed handling without silently weakening block policy.

## Security invariants

- No private key or Management credential is committed or exposed through public extension endpoints.
- No raw prompt, attachment content, matched value, provider cookie, or channel token appears in logs or diagnostic state.
- Block occurs before provider handlers receive a confirmed sensitive file.
- Unsupported or unavailable inspection is never represented as clean.
- Audit mode cannot block.
- Existing ambiguity protections in browser/network correlation remain unchanged.
- Normal browser windows are not restarted or closed by installation or tests.
