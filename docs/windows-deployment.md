# Windows 11 deployment

## Build

Install Go 1.26 or newer, then run from the repository root:

```powershell
go test ./agent/themis
go build -o .\agent\themis-agent.exe ./agent/cmd/themis
.\agent\themis-agent.exe version
```

When building from the `agent` module directory instead:

```powershell
cd agent
go test ./themis
go build -o themis-agent.exe ./cmd/themis
```

## Build the Windows installer

The Inno Setup package includes the signed agent, published rules, tray launcher, and uninstall hooks. It prompts for the Management events URL and access token, then starts the interactive tray agent.

```powershell
.\scripts\build-windows-installer.ps1 `
  -ISCC C:\Tools\InnoSetup\ISCC.exe `
  -SignTool C:\Tools\WindowsSDK\x64\signtool.exe `
  -CreateTestCertificate
```

`-CreateTestCertificate` uses a self-signed certificate named `Themis Test Code Signing`. The package is signed, but Windows reports its publisher as untrusted until the exported test certificate is explicitly trusted. Use an organization OV/EV certificate for production instead; do not distribute the test private key.

The output is `installer/output/Themis-Endpoint-Agent-0.1.21-Windows-x64.exe`. The default Management URL is `http://10.128.1.93:8081/api/events`; override it with `-ManagementUrl` when building for another server.

Native clipboard and USB sensors remain disabled by default. Build an acceptance package with `-EnableClipboardSensor` and/or `-EnableUSBSensor`; those switches pass `-ClipboardSensor` and `-USBSensor` to the installed tray agent. Do not enable them fleet-wide before their acceptance records pass.

## Install the local inspection agent

The installation script copies the binary and signed rules to `C:\ProgramData\Themis`, generates a random local API token, restricts the installation directory to SYSTEM and Administrators, and registers an interactive at-logon scheduled task for the installing user. The task starts the Windows tray application, which also runs the local inspection API. A SYSTEM startup task cannot display a tray icon in the user's desktop session.

Run an elevated PowerShell from the repository root:

```powershell
.\scripts\install-windows.ps1 `
  -BinaryPath .\agent\themis-agent.exe `
  -ManagementUrl http://127.0.0.1:8787/api/events `
  -ApprovedProviders "Gemini,Microsoft Copilot" `
  -Start
```

The default mode is `audit` with Pipelock `enforce=false`: findings are observed without blocking or modifying traffic. Use `-Mode balanced` or `-Mode strict` only after validation. Optional parameters include `-PresidioUrl`, `-GuardrailUrl`, `-FirewallUrl`, `-FailClosed`, `-ClipboardSensor`, and `-USBSensor`. Native clipboard and USB sensors require the interactive tray session and remain disabled unless explicitly requested.

Redacted conversation export is enabled by default for the console. Pipelock matched text and analyzer offsets are redacted before export. Use `-DisableConversationContent` for metadata-only evidence.

The generated `C:\ProgramData\Themis\agent.json` contains the local API token and arguments. It is not committed to Git. The scheduled task runs `scripts/start-agent.ps1` in the installing user's interactive session and restarts on failure. For a headless API without a tray icon, run `themis-agent.exe serve` instead.

The tray menu displays:

- Installed agent version.
- Running or paused inspection status.
- Configured Themis Management host and live health-check result.
- Canonical active policy hash as the policy version identifier.
- Pause/resume and quit controls.

In central-gateway mode, pausing disables this Windows user's gateway proxy setting; resume restores the configured gateway. Other endpoints and the shared gateway are unaffected. Local `/v1/inspect` calls also return HTTP 503 with code `agent_paused` while paused.

Check health from an elevated local session:

```powershell
Invoke-RestMethod http://127.0.0.1:8765/health
```

## Diagnostic logs

Setup and runtime diagnostics are written automatically to `C:\ProgramData\Themis\logs`:

- `setup.log`: endpoint configuration, scheduled-task creation, and startup errors.
- `launcher.log`: hidden PowerShell launcher and agent exit errors.
- `agent.jsonl`: structured component lifecycle events, including tray initialization and API listen state.

The agent rotates `agent.jsonl` to one `.1` archive at 10 MB. Set `THEMIS_DISABLE_LOGS=1` for a diagnostic-disabled process or `THEMIS_LOG_FILE` to redirect the structured log during testing. Logs contain component metadata but intentionally exclude access tokens, matched secrets, prompts, and inspected content.

Failed evidence deliveries are queued as redacted JSON events under `C:\ProgramData\Themis\queue`, with a 250 MB per-destination limit and retry every 30 seconds. Set `THEMIS_QUEUE_DIR` to override the queue location or `THEMIS_DISABLE_QUEUE=1` for a process that must not retain offline evidence.

Use the token from the protected configuration for inspection calls:

```powershell
$config = Get-Content C:\ProgramData\Themis\agent.json | ConvertFrom-Json
$headers = @{ Authorization = "Bearer $($config.api_token)" }
Invoke-RestMethod -Uri http://127.0.0.1:8765/v1/inspect -Method Post -Headers $headers -ContentType application/json -Body '{"transport":"http","direction":"outbound","host":"gemini.google.com","text":"benign test"}'
```

## Central gateway mediation

Version 0.1.10 enrolls Windows into the central gateway at `10.128.1.93:8889`. The installer downloads the public gateway CA through authenticated Management, verifies its Themis identity, adds it to the machine root trust store, and sets the current user's Windows proxy. Local Pipelock mediation and local CA generation are disabled in this mode; the endpoint retains only tray/status, heartbeat, update, and enrollment functions.

Pause/resume changes the current user's gateway proxy enrollment. It does not stop the shared gateway or affect other endpoints. Use `-DisableBrowserMediation` for heartbeat/API-only installation. Uninstall restores the original proxy settings, including across upgrades, and removes the gateway CA by thumbprint. Restart Chrome or Edge after enrollment.

The gateway runs signed Pipelock policy, provider attribution, TLS interception, and privacy-safe evidence export on `10.128.1.93`. Presidio and Guardrail analysis is asynchronous on the server. Microsoft authentication and other explicitly configured passthrough hosts remain outside HTTPS content inspection; direct/unmediated connections are also outside coverage.

Pipelock's standalone mediation commands remain available:

```powershell
themis-agent.exe run --help
themis-agent.exe mcp --help
```

Review the selected Pipelock preset and TLS behavior before enforcement. Direct connections, TLS passthrough, and traffic outside the configured mediation path are not content-inspected. The capture observer exports supported Pipelock proxy decisions through Themis Engine without rescanning raw content.

## Endpoint-local Browser Security

Agent 0.1.26 and Browser Sensor 0.2.0 add local enforcement for supported Chrome and Edge flows without requiring the central web proxy for every decision:

- Access Control can evaluate signed destination rules before main-frame delivery only when an active Block or Ask rule exists and Settings → General → pre-delivery navigation interception is explicitly enabled. This rollout flag is default-off until real-browser acceptance succeeds. Continue creates a tab-bound, exact-URL, one-time exception. Static host rules do not require an external provider.
- Secure Browsing supports protected-domain password-verifier enrollment, verified password-reuse decisions, exclusions, Safe Search on supported Google/Bing/DuckDuckGo destinations, provider-backed Search Reputation annotations, and Windows Chrome/Edge Incognito enterprise policy. `None` leaves existing Incognito configuration untouched.
- DLP supports Gemini, Microsoft Copilot, Gmail, Outlook, Facebook, OneDrive, and Google Drive according to each adapter's declared capabilities. Prompt, Paste, Copy, and upload inspection remain limited to captured actions. Upload Block is unconditional; Prevent and Ask require matching data-type evidence.
- File Profiles provide extension restrictions, optional size limits, and independent upload/download Open/Close behavior for size or incomplete-inspection outcomes. When the separately signed, default-off download rollout flag is enabled, downloads pause for a local metadata decision and then resume or cancel. This is in-progress containment, not pre-delivery file-content inspection.
- Per-rule Logging controls privacy-safe matched-rule evidence. Raw justification is never exported; only its digest and length are retained when supplied.

These are browser-adapter capabilities, not automatic interception of every application, request, or response. Real Chrome and Edge acceptance tests are required before enabling fleet-wide blocking. The unpacked production build must be regenerated with `npm run build:unpacked`; it preserves the established public key and extension ID.

### URL category and reputation provider

Set `url_verdict_url` and, when required, `url_verdict_token` in the protected `C:\ProgramData\Themis\agent.json`, then restart the Themis endpoint task. The launcher maps these values to `THEMIS_URL_VERDICT_URL` and `THEMIS_URL_VERDICT_TOKEN` for the agent process. Do not put provider credentials in policy comments, command-line arguments, or signed policy payloads. `url_verdict_scope` defaults to `host`, so only scheme/host/port are sent to the provider. Set it to `url` only when exact URL IOC matching is approved and path/query disclosure is acceptable. When the Management relay is enabled, signed policy automatically selects Management's `/api/url-verdict/lookup` route and its SIC-aware client; a configured direct provider URL is only an explicit alternative.

The agent sends a destination-only request:

```json
{"url":"https://destination.example/path"}
```

The provider returns bounded JSON with this contract:

```json
{
  "provider": "organization-url-verdict",
  "provider_version": "2026.12",
  "categories": ["business"],
  "confidence": 0.95,
  "expires_at": "2026-12-21T12:00:00Z"
}
```

Management provides 60 canonical URL labels in a searchable, grouped multi-select shared by Access Control and Secure Browsing. The catalog covers security/reputation, regulated content, web applications, general destinations, and infrastructure/unclassified labels. Selected IDs are signed into `risk_categories`; the configured provider must return equivalent IDs or supported aliases. The agent maps common provider labels such as `betting` to `gambling`, `pornography` to `adult_content`, `credential_theft` to `phishing`, and `cloud_storage` to `online_storage`. Spaces and hyphens in known labels are normalized, duplicate aliases collapse to one canonical ID, and unknown custom labels remain lowercase and otherwise unchanged. Existing provider-specific custom labels are preserved during rule edits, but selecting a canonical label does not create provider coverage.

Use a trusted provider controlled by the organization. The adapter requires HTTPS outside loopback, uses TLS 1.2 or newer, rejects embedded URL credentials and invalid/ancient verdicts, and bounds provider responses. Categories are matched case-insensitively to signed Access Control or Zero Phishing rules. Results are cached only until the provider expiry, capped at 24 hours. Lookup timeout is 3 seconds. If no definitive static rule matches, the signed browser failure mode determines whether an unknown result is allowed or blocked. Provider response bodies and errors are not copied into evidence.

### Central open-source verdict service

The repository includes `themis-url-verdict`, an authenticated central service backed by SQLite. It imports UT1 domain/URL categories and Phishing.Database active domains/links, normalizes aliases, and serves the existing provider contract. It stores public feed entries, not endpoint browsing history. No source supplies a numeric confidence value, so the service currently returns `confidence: 0` rather than inventing one.

The Compose service is disabled by default and uses the `url-verdict` profile. It requires a dedicated provider token and TLS certificate/key. Feed updates are separately disabled by default.

```sh
docker compose --profile url-verdict up -d --build url-verdict
```

Set `THEMIS_URL_VERDICT_TOKEN`, place `url-verdict.crt`, `url-verdict.key`, and the issuing CA certificate in `deploy/tls`, then set `THEMIS_URL_VERDICT_UPDATE=1` only after approving feed use. The default host binding is `127.0.0.1:9092`; remote endpoint access requires an explicit bind override and a certificate valid for the service hostname. The default healthcheck uses `https://localhost:8790/health` and the configured CA.

- UT1 is synchronized daily when updates are enabled, streamed into a transactional database replacement, and used under **CC BY-SA 4.0** with Université Toulouse Capitole / Fabrice Prigent attribution. The default is the direct `heimdall2.ut-capitole.fr` HTTPS download because redirects are not followed. Archive members are never extracted by untrusted path. Up to 10,000 malformed records are skipped with an aggregate log; exceeding that bound, database failures, and archive failures preserve working data.
- Phishing.Database domains and links are refreshed every six hours when enabled, verified against published SHA-256 checksums, and used under its **MIT** license. Empty replacements and excessive malformed records are rejected; up to 10,000 invalid domain/URL records are skipped with an aggregate log while database errors still roll back the update. An approved offline snapshot can be imported with `themis-url-verdict import --db /data/url-verdict.db --file /snapshots/phishing.txt --name phishing-database-domains --kind domain --license 'MIT — Phishing.Database' --sha256 <published-sha256>` in the provider's secure container context with a read-only snapshot mount. Use `--kind url` for links. The command verifies the bytes before import and does not enable scheduled updates.
- URLhaus is not enabled by this implementation. It can be added later with an organization Auth-Key and a separate terms/commercial-use review.

### Management SIC relay and endpoint cache

Enable **Settings → General → Central URL category and reputation → centralized lookups** to route endpoint verdict requests through Management's authenticated `/api/url-verdict/lookup` SIC route. Management validates the signed raw body and forwards only the host-only destination to the configured central provider. It does not append the destination to the event store. The provider token is read from `THEMIS_URL_VERDICT_TOKEN` in Management's protected environment and is never returned to the browser or endpoint policy payload.

The same console section configures the central service's UT1 and Phishing.Database source URLs, checksum URLs, update intervals, and update enablement through authenticated provider-control calls. The central service persists this configuration in SQLite and checks it every minute; enabled sources run only when their configured interval is due. Provider status displays actual source version, entry count, update timestamp, and license metadata.

Endpoint cache retention is configurable from 1 to 30 days and defaults to 30 days. The cache stores only destinations actually looked up, is capped at 10,000 entries, and uses an atomic mode-0600 JSON file at `C:\ProgramData\Themis\url-verdict-cache.json`. Fresh verdicts still honor the provider's `expires_at`. When fresh lookup fails, an expired cached verdict can be used only within the configured retention period and only when **Allow stale cached verdicts on provider failure** is enabled. Such results carry `stale: true` and their original observation metadata; they do not extend freshness. Disable stale fallback when a fresh decision is mandatory. A relay-disabled endpoint does not use stale cache entries to continue category enforcement.

The central provider defaults to `https://url-verdict:8790`. Its certificate should include both the `url-verdict` service hostname and `localhost` for the container healthcheck. Management must trust the issuing internal CA explicitly, for example with `NODE_EXTRA_CA_CERTS=/tls/sic-ca.pem` in its protected deployment environment.

### Integration boundaries

- External IdP synchronization and Intune, Jamf, Kandji, JumpCloud, and Workspace ONE operations require real credentials, administrator consent, and platform-specific validation. Local directory objects do not imply an external connector is connected.
- Microsoft Purview sensitivity-label enforcement requires actual label metadata extraction; label names or UUIDs alone are not detection evidence.
- Check Point migration requires a verified exported policy schema. Threat Prevention and Global Exclusions can be mapped additively only after that contract exists; DLP must not be migrated implicitly, and old device groups remain read-only references.
- File emulation, content extraction beyond the existing supported formats, and Redact replay for held browser actions require separately verified backends and offset-safe enforcement. Do not enable these through metadata-only UI settings.

## Signed updates and policy rollout

The bootstrap installer downloads Management's pinned Ed25519 update public key and stores it at `C:\ProgramData\Themis\update-public.pem`. The tray checks the signed agent manifest every 5 minutes. Updates are accepted only after payload signature and binary SHA-256 verification. A hidden helper stages the replacement, restarts the Themis task, checks `/health`, and restores `themis-agent.backup.exe` if validation fails. Update diagnostics are written to `C:\ProgramData\Themis\logs\update.log`.

Signed console policies and connection profiles are checked by the central gateway every 30 seconds. Accepted changes use Pipelock hot reload without reinstalling the endpoint. The gateway's policy hash and evidence records show the applied version. `update-public.pem` is provisioned only during initial installation; subsequent releases cannot change the pinned key without a new trusted provisioning step.

## Update and remove

Stop the scheduled task before replacing the binary. Re-run the installer to update the installation and task definition.

```powershell
.\scripts\uninstall-windows.ps1
```

Configuration and rules are retained by default. To remove the entire local installation after unregistering the task:

```powershell
.\scripts\uninstall-windows.ps1 -RemoveData
```

## Production checklist

- Add signed releases and verify the agent binary before installation.
- Add native SCM support or use a managed service wrapper if required by fleet tooling.
- Add endpoint enrollment, mutual TLS, remote management authentication, and tenant-aware authorization.
- Test each approved browser and installed-application mediation path.
- Deploy Presidio locally or in a trusted private boundary.
- Test fail-open/fail-closed behavior, evidence retention, policy rollout, and incident response before fleet-wide blocking.
