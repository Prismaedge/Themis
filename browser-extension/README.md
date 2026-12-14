# Themis Browser Sensor

Managed Manifest V3 Chrome/Edge extension for Gemini and Microsoft Copilot prompt observation and endpoint-local upload inspection with Pipelock.

## Scope and enforcement

- Normal tabs on `gemini.google.com`, `copilot.com`, `copilot.microsoft.com`, and `copilot.cloud.microsoft`.
- Capture-phase file selection and drag/drop interception before provider handlers receive files.
- Local, bounded native-messaging chunks; raw content is not written to extension storage or evidence logs.
- `block` policy blocks confirmed findings. `observe` and `redact` remain non-blocking in this browser release.
- Multiple selected files are all inspected before one replay. A prompt submitted during inspection is suppressed with `inspection_pending`; retry after the upload completes.
- PDF text is extracted locally with the bundled PDF.js worker. Image-only PDFs receive no OCR and are `unsupported`, never clean.
- `.doc`, `.xls`, and `.ppt` use bounded read-only Office COM automation with macros disabled. Missing Office, encryption, corruption, or parser failure is incomplete/unsupported.

Supported suffixes are `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.pdf`, `.txt`, and `.csv`. Unsupported, incomplete, paused, timed-out, and unavailable inspection follows Management's `inspection_failure_mode`:

- `fail_open` (default): replay with an explicit warning outcome.
- `fail_closed`: suppress provider delivery under an active block policy.

Audit/observe mode never blocks, including when fail-closed is selected. The last signed policy action and failure mode are cached without content so native outages and browser restart recovery retain failure behavior. Native calls have a 30-second deadline and return `inspection_timeout` when exceeded.

## Managed installation

Management creates a stable CRX using an RSA 2048 key retained at `<THEMIS_DATA_DIR>/browser-sensor-private.pem` with mode `0600`. The key is never returned by an API or included in the package. The extension ID comes from the public key and remains stable across restarts.

Authenticated `GET /api/browser-sensor/metadata` returns only the ID, package version, SHA-256, and minimum agent version. Only these package routes are public:

- `GET /browser-sensor/manifest.xml` as `application/xml`
- `GET /browser-sensor/themis-browser-sensor.crx` as `application/x-chrome-extension`

The standalone `Install-ThemisManagedBrowser.ps1` validates Management metadata, registers the native host for the exact packaged origin, and writes one numbered, deduplicated `<extension-id>;<management-manifest-url>` entry under Chrome and Edge `ExtensionInstallForcelist`. Existing unrelated values are preserved. Installation takes effect on the next browser launch; the standalone managed installer never restarts browsers or uses an unpacked directory, `--load-extension`, or RunOnce fallback.

The Windows endpoint installer uses explicit manual mode instead. It copies the production unpacked extension to `C:\ProgramData\Themis\browser-sensor`, grants local users read/execute access, validates its public-key identity against Management, registers the matching native host, and writes `C:\ProgramData\Themis\Browser-Sensor-Install.txt`. The setup completion message directs the user to **Developer mode → Load unpacked** in Chrome and Edge. Manual mode writes no browser force-install policy and does not use `--load-extension` or RunOnce. The production payload excludes fixture code and private keys.

Set `THEMIS_MANAGEMENT_PUBLIC_URL` to the externally reachable Management base URL before deployment. Self-hosted force-install requires a trusted managed Windows device (AD/MDM); on unmanaged devices, use the bundled production unpacked package or publish a store-hosted extension. Current Chrome rejects assisted self-signed CRX installation on unmanaged devices with `CRX_REQUIRED_PROOF_MISSING`. Protect and back up the CRX private key separately from public metadata. Rollback removes only the matching Themis policy/native-host registration and preserves the existing event store and other browser extensions.

Desktop applications that bypass the browser and Windows proxy, and file-system minifilter/kernel blocking, are outside this release.

## Build and unit test

Use Node 24 or later for the extension. Management's CRX runtime uses Node 26 because `crx` 6 requires it.

```powershell
npm ci
npm test
npm run build
```

The production package uses `dist/service-worker.js`, IIFE `dist/content.js`, and `dist/pdf.worker.mjs`. Only that worker is exposed as a web-accessible resource to approved origins. Do not load `manifest.fixture.json` as a production manifest.

## Isolated Chrome and Edge acceptance

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-ThemisBrowserSensor.ps1 -Browser Both
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-ThemisManagedInstall.ps1 -Browser Both -AgentListen 127.0.0.1:18765
```

The first runner builds a separate agent, starts loopback-only services, loads an unpacked fixture extension through CDP, and exercises benign allow, confirmed block, file input, drop, text-bearing PDF, image-only PDF failure modes, pending prompts, native outage, audit mode, and replay de-duplication. Results are written to `.build/fixture/enforcement-results-chrome.json` and `enforcement-results-edge.json`.

The second runner requires administrator elevation and a trusted AD/MDM-managed Windows device for real browser policy keys and self-hosted force-install. It serves a synthetic fixture CRX through disposable Management, uses fresh browser profiles, and does not invoke the unpacked loader. It fails before browser-policy changes on an unmanaged device. Results are written to `.build/managed-install/managed-install-results.json` only after packed installation and native observation pass.

Both runners stop only their own agent, services, native host, and profile-matched browser processes. They restore prior Themis policy/native-host values and never close the user's normal browser. Result files contain no raw prompt, file content, matched values, or credentials.

Use `-Browser Chrome` or `-Browser Edge` for one browser. Use `-SkipAgentBuild` only when the existing test binary was built from the current source.

## Native-host registration

Managed installation handles registration automatically. For an isolated manual fixture only:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Register-ThemisNativeHost.ps1 `
  -ExtensionId '<actual-extension-id>' `
  -LocalApiTokenFile '<local-api-token-file>' `
  -AgentBinary '<path-to-themis-agent.exe>' `
  -ConfigRoot '<workspace-local-config-directory>' `
  -InstallRoot '<workspace-local-binary-directory>'
```

The helper copies the agent as `themis-native-host.exe`, writes one exact `allowed_origins` entry, and stores the loopback address and local API token in `browser-sensor.json`. It does not copy the Management token. The temporary local token file is deleted after registration.

## Evidence boundaries

- `THEMIS_API_TOKEN` is mandatory for `POST /v1/browser/observations`.
- The original-file SHA-256 remains separate from extracted-text and normalized correlation digests.
- Raw chunks and extracted text are released after inspection, abort, failure, or expiry.
- Evidence contains safe finding summaries and attachment metadata, not matched values or raw document text.
- Browser evidence correlates with network evidence only through unambiguous endpoint/provider/artifact/attempt context; unmatched observations do not invent provider conversation IDs.
