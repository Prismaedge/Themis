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

The output is `installer/output/Themis-Endpoint-Agent-0.1.18-Windows-x64.exe`. The default Management URL is `http://10.128.1.93:8080/api/events`; override it with `-ManagementUrl` when building for another server.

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

Version 0.1.10 enrolls Windows into the central gateway at `10.128.1.93:8888`. The installer downloads the public gateway CA through authenticated Management, verifies its Themis identity, adds it to the machine root trust store, and sets the current user's Windows proxy. Local Pipelock mediation and local CA generation are disabled in this mode; the endpoint retains only tray/status, heartbeat, update, and enrollment functions.

Pause/resume changes the current user's gateway proxy enrollment. It does not stop the shared gateway or affect other endpoints. Use `-DisableBrowserMediation` for heartbeat/API-only installation. Uninstall restores the original proxy settings, including across upgrades, and removes the gateway CA by thumbprint. Restart Chrome or Edge after enrollment.

The gateway runs signed Pipelock policy, provider attribution, TLS interception, and privacy-safe evidence export on `10.128.1.93`. Presidio and Guardrail analysis is asynchronous on the server. Microsoft authentication and other explicitly configured passthrough hosts remain outside HTTPS content inspection; direct/unmediated connections are also outside coverage.

Pipelock's standalone mediation commands remain available:

```powershell
themis-agent.exe run --help
themis-agent.exe mcp --help
```

Review the selected Pipelock preset and TLS behavior before enforcement. Direct connections, TLS passthrough, and traffic outside the configured mediation path are not content-inspected. The capture observer exports supported Pipelock proxy decisions through Themis Engine without rescanning raw content.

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
