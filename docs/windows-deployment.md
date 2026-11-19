# Windows 11 deployment

## Build

Install Go 1.26 or newer, then run from the repository root:

```powershell
go test ./agent/atlas
go build -o .\agent\atlas-agent.exe ./agent/cmd/atlas
.\agent\atlas-agent.exe version
```

When building from the `agent` module directory instead:

```powershell
cd agent
go test ./atlas
go build -o atlas-agent.exe ./cmd/atlas
```

## Install the local inspection agent

The installation script copies the binary and signed rules to `C:\ProgramData\Atlas`, generates a random local API token, restricts the installation directory to SYSTEM and Administrators, and registers an interactive at-logon scheduled task for the installing user. The task starts the Windows tray application, which also runs the local inspection API. A SYSTEM startup task cannot display a tray icon in the user's desktop session.

Run an elevated PowerShell from the repository root:

```powershell
.\scripts\install-windows.ps1 `
  -BinaryPath .\agent\atlas-agent.exe `
  -ManagementUrl http://127.0.0.1:8787/api/events `
  -ApprovedProviders "Gemini,Microsoft Copilot" `
  -Start
```

Optional parameters include `-PresidioUrl`, `-GuardrailUrl`, `-FirewallUrl`, `-Mode strict`, and `-FailClosed`. Do not add `-IncludeRedactedContent` unless the audit workflow explicitly permits redacted conversation export.

The generated `C:\ProgramData\Atlas\agent.json` contains the local API token and arguments. It is not committed to Git. The scheduled task runs `scripts/start-agent.ps1` in the installing user's interactive session and restarts on failure. For a headless API without a tray icon, run `atlas-agent.exe serve` instead.

The tray menu displays:

- Installed agent version.
- Running or paused inspection status.
- Configured Atlas Management host and live health-check result.
- Canonical active policy hash as the policy version identifier.
- Pause/resume and quit controls.

Pausing returns HTTP 503 with code `agent_paused` for new inspection calls. It does not silently allow requests and does not pause a separately running Pipelock proxy.

Check health from an elevated local session:

```powershell
Invoke-RestMethod http://127.0.0.1:8765/health
```

Use the token from the protected configuration for inspection calls:

```powershell
$config = Get-Content C:\ProgramData\Atlas\agent.json | ConvertFrom-Json
$headers = @{ Authorization = "Bearer $($config.api_token)" }
Invoke-RestMethod -Uri http://127.0.0.1:8765/v1/inspect -Method Post -Headers $headers -ContentType application/json -Body '{"transport":"http","direction":"outbound","host":"gemini.google.com","text":"benign test"}'
```

## Configure mediation separately

The installed logon task runs the unified inspection API with tray controls. Applications or connectors must submit traffic to it, or a Pipelock proxy integration must forward mediated flows into it. This installation does not set system proxy settings, install a TLS certificate, or intercept all processes.

Pipelock's standalone mediation commands remain available:

```powershell
atlas-agent.exe run --help
atlas-agent.exe mcp --help
```

Review the selected Pipelock preset and TLS behavior before enforcement. Direct connections, TLS passthrough, and traffic outside the configured mediation path are not content-inspected. Automatic proxy-to-Engine forwarding is a documented remaining integration step.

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
- Complete proxy-to-Engine forwarding and test each approved browser/application path.
- Deploy Presidio locally or in a trusted private boundary.
- Test fail-open/fail-closed behavior, evidence retention, policy rollout, and incident response before fleet-wide blocking.
