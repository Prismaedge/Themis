[CmdletBinding()]
param(
    [string]$BinaryPath = '',
    [string]$RulesDir = '',
    [string]$ManagementUrl = '',
    [string]$PresidioUrl = '',
    [string]$GuardrailUrl = '',
    [string]$FirewallUrl = '',
    [string]$ApprovedProviders = '',
    [string]$ManagementToken = '',
    [string]$ManagementTokenFile = '',
    [ValidateSet('balanced', 'strict', 'audit')]
    [string]$Mode = 'audit',
    [switch]$FailClosed,
    [switch]$IncludeRedactedContent,
    [switch]$DisableConversationContent,
    [switch]$DisableBrowserMediation,
    [switch]$Start
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell session.'
}

$scriptRoot = $PSScriptRoot
if (-not $scriptRoot) { $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition }
if (-not $BinaryPath) {
    if (-not $scriptRoot) { throw 'Unable to resolve the Atlas installer script directory.' }
    $BinaryPath = Join-Path $scriptRoot '..\agent\atlas-agent.exe'
}
if (-not $RulesDir) {
    if (-not $scriptRoot) { throw 'Unable to resolve the Atlas installer script directory.' }
    $RulesDir = Join-Path $scriptRoot '..\rules\published'
}

$setupLogDir = Join-Path $env:ProgramData 'Atlas\logs'
New-Item -ItemType Directory -Path $setupLogDir -Force | Out-Null
$transcriptStarted = $false
try {
    Start-Transcript -Path (Join-Path $setupLogDir 'setup.log') -Append | Out-Null
    $transcriptStarted = $true
    Write-Output 'Atlas endpoint configuration started.'
} catch {
    Write-Warning "Unable to start setup transcript: $($_.Exception.Message)"
}

if ($ManagementTokenFile) {
    try {
        $ManagementToken = (Get-Content -LiteralPath $ManagementTokenFile -Raw).Trim()
    } finally {
        Remove-Item -LiteralPath $ManagementTokenFile -Force -ErrorAction SilentlyContinue
    }
}

$BinaryPath = (Resolve-Path -LiteralPath $BinaryPath).Path
$RulesDir = (Resolve-Path -LiteralPath $RulesDir).Path
$installRoot = Join-Path $env:ProgramData 'Atlas'
$installedRules = Join-Path $installRoot 'rules\published'
$installedBinary = Join-Path $installRoot 'atlas-agent.exe'
$installedLauncher = Join-Path $installRoot 'start-agent.ps1'
$configPath = Join-Path $installRoot 'agent.json'

New-Item -ItemType Directory -Path $installRoot, $installedRules -Force | Out-Null
Copy-Item -LiteralPath $BinaryPath -Destination $installedBinary -Force
Copy-Item -Path (Join-Path $RulesDir '*') -Destination $installedRules -Recurse -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'start-agent.ps1') -Destination $installedLauncher -Force

$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$tokenBytes = New-Object byte[] 32
$rng.GetBytes($tokenBytes)
$apiToken = ($tokenBytes | ForEach-Object { $_.ToString('x2') }) -join ''
$rng.Dispose()

$arguments = @('tray', '--listen', '127.0.0.1:8765', '--rules', $installedRules, '--mode', $Mode)
$proxyBackup = $null
if (-not $DisableBrowserMediation) {
    $tlsDir = Join-Path $installRoot 'tls'
    $caCert = Join-Path $tlsDir 'ca.pem'
    $caKey = Join-Path $tlsDir 'ca-key.pem'
    New-Item -ItemType Directory -Path $tlsDir -Force | Out-Null
    if (-not (Test-Path $caCert) -or -not (Test-Path $caKey)) {
        & $installedBinary tls init --out $tlsDir --org 'Atlas Endpoint'
        if ($LASTEXITCODE -ne 0) { throw 'Unable to generate the Atlas TLS interception CA.' }
    }
    & certutil.exe -addstore -f ROOT $caCert | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to trust the Atlas TLS interception CA.' }
    $arguments += @('--browser-listen', '127.0.0.1:8888', '--tls-ca-cert', $caCert, '--tls-ca-key', $caKey)

    $internetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $currentProxy = Get-ItemProperty -Path $internetSettings
    $proxyBackup = [ordered]@{
        ProxyEnable = [int]$currentProxy.ProxyEnable
        ProxyServer = [string]$currentProxy.ProxyServer
        ProxyOverride = [string]$currentProxy.ProxyOverride
    }
    $overrides = @('localhost', '127.0.0.1', '<local>')
    if ($ManagementUrl) { $overrides = @(([Uri]$ManagementUrl).Host) + $overrides }
    Set-ItemProperty -Path $internetSettings -Name ProxyEnable -Value 1
    Set-ItemProperty -Path $internetSettings -Name ProxyServer -Value '127.0.0.1:8888'
    Set-ItemProperty -Path $internetSettings -Name ProxyOverride -Value (($overrides | Select-Object -Unique) -join ';')
    Write-Output 'Pipelock TLS browser mediation enabled on 127.0.0.1:8888.'
}
$urlFlags = [ordered]@{
    ManagementUrl = '--management-url'
    PresidioUrl = '--presidio-url'
    GuardrailUrl = '--guardrail-url'
    FirewallUrl = '--firewall-url'
}
foreach ($entry in $urlFlags.GetEnumerator()) {
    $value = Get-Variable -Name $entry.Key -ValueOnly
    if ($value) { $arguments += @($entry.Value, $value) }
}
if ($ApprovedProviders) { $arguments += @('--approved-providers', $ApprovedProviders) }
if ($FailClosed) { $arguments += '--fail-closed' }
if ($IncludeRedactedContent -or -not $DisableConversationContent) { $arguments += '--include-redacted-content' }

$updateKeyPath = Join-Path $installRoot 'update-public.pem'
if ($ManagementUrl) {
    $updateKeyUri = ([Uri]$ManagementUrl).GetLeftPart([System.UriPartial]::Authority) + '/api/agent/update-key'
    Invoke-WebRequest -Uri $updateKeyUri -Headers @{ Authorization = "Bearer $ManagementToken" } -OutFile $updateKeyPath
    if (-not (Test-Path $updateKeyPath)) { throw 'Unable to provision the signed agent update key.' }
    $arguments += @('--update-public-key', $updateKeyPath)
}

$config = [ordered]@{
    binary_path = $installedBinary
    api_token = $apiToken
    management_token = $ManagementToken
    guardrail_token = $ManagementToken
    proxy_backup = $proxyBackup
    arguments = $arguments
}
$config | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath -Encoding UTF8

# Protect the local API token and agent configuration.
& icacls.exe $installRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to secure the Atlas installation directory.' }

# Tray icons require an interactive desktop, not a SYSTEM startup session.
$taskName = 'Atlas Agent'
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$installedLauncher`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings -Description 'Atlas tray icon and local AI endpoint inspection API' | Out-Null
if ($Start) { Start-ScheduledTask -TaskName $taskName }

Write-Host "Atlas installed at $installRoot"
Write-Host "Local API token and arguments: $configPath"
Write-Host 'Coverage requires an explicitly configured mediation or inspection path.'
Write-Host "Setup log: $setupLogDir\setup.log"
if ($transcriptStarted) { Stop-Transcript | Out-Null }
