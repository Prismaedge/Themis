[CmdletBinding()]
param(
    [string]$BinaryPath = '',
    [string]$RulesDir = '',
    [string]$BrowserSensorDir = '',
    [string]$ManagementUrl = '',
    [string]$PresidioUrl = '',
    [string]$GuardrailUrl = '',
    [string]$FirewallUrl = '',
    [string]$GatewayProxy = 'http://10.128.1.93:8888',
    [string]$NumbatSourceDir = '',
    [string]$ApprovedProviders = '',
    [string]$ManagementToken = '',
    [string]$ManagementTokenFile = '',
    [ValidateSet('balanced', 'strict', 'audit')]
    [string]$Mode = 'audit',
    [switch]$FailClosed,
    [switch]$IncludeRedactedContent,
    [switch]$DisableConversationContent,
    [switch]$DisableBrowserMediation,
    [switch]$DisableNumbat,
    [switch]$ClipboardSensor,
    [switch]$USBSensor,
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
. (Join-Path $scriptRoot 'agent-arguments.ps1')
. (Join-Path $scriptRoot '..\browser-extension\scripts\Get-ThemisExtensionId.ps1')
Assert-ThemisManagementURL -Url $ManagementUrl
if (-not $BinaryPath) {
    if (-not $scriptRoot) { throw 'Unable to resolve the Themis installer script directory.' }
    $BinaryPath = Join-Path $scriptRoot '..\agent\themis-agent.exe'
}
if (-not $RulesDir) {
    if (-not $scriptRoot) { throw 'Unable to resolve the Themis installer script directory.' }
    $RulesDir = Join-Path $scriptRoot '..\rules\published'
}
if (-not $BrowserSensorDir) {
    if (-not $scriptRoot) { throw 'Unable to resolve the Themis installer script directory.' }
    $BrowserSensorDir = Join-Path $scriptRoot '..\browser-extension\unpacked'
}

$setupLogDir = Join-Path $env:ProgramData 'Themis\logs'
New-Item -ItemType Directory -Path $setupLogDir -Force | Out-Null
$transcriptStarted = $false
try {
    Start-Transcript -Path (Join-Path $setupLogDir 'setup.log') -Append | Out-Null
    $transcriptStarted = $true
    Write-Output 'Themis endpoint configuration started.'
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

$managementAdminHeaders = @{}
if ($ManagementToken) {
    $managementAdminHeaders.Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("themis:$ManagementToken"))
}

# PowerShell HTTPS downloads use Windows trust rather than the Go agent's CA
# pinning. Provision the supplied internal SIC root before the first request.
if ($ManagementUrl -and ([Uri]$ManagementUrl).Scheme -eq 'https' -and $env:THEMIS_MANAGEMENT_CA_FILE) {
    $managementCAPath = (Resolve-Path -LiteralPath $env:THEMIS_MANAGEMENT_CA_FILE -ErrorAction Stop).Path
    $caPem = Get-Content -LiteralPath $managementCAPath -Raw
    if ($caPem -match 'PRIVATE KEY') { throw 'The Management CA bundle must contain public certificates only.' }
    $managementCA = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($managementCAPath)
    $basicConstraints = @($managementCA.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
    if (-not $basicConstraints.Count -or -not $basicConstraints[0].CertificateAuthority) {
        throw 'The Management CA file is not a CA certificate.'
    }
    $trustedRoot = "Cert:\LocalMachine\Root\$($managementCA.Thumbprint)"
    if (-not (Test-Path -LiteralPath $trustedRoot)) {
        Import-Certificate -FilePath $managementCAPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    }
    Write-Output "Internal Management CA trusted for installation: $($managementCA.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false))"
    $managementCA.Dispose()
}

$BinaryPath = (Resolve-Path -LiteralPath $BinaryPath).Path
$RulesDir = (Resolve-Path -LiteralPath $RulesDir).Path
$BrowserSensorDir = (Resolve-Path -LiteralPath $BrowserSensorDir).Path
$installRoot = Join-Path $env:ProgramData 'Themis'
$installedRules = Join-Path $installRoot 'rules\published'
$installedBrowserSensorDir = Join-Path $installRoot 'browser-sensor'
$browserInstructionsPath = Join-Path $installRoot 'Browser-Sensor-Install.txt'
$installedBinary = Join-Path $installRoot 'themis-agent.exe'
$installedLauncher = Join-Path $installRoot 'start-agent.ps1'
$installedStop = Join-Path $installRoot 'stop-agent.ps1'
$installedNumbatDir = Join-Path $installRoot 'numbat'
$installedNumbatBinary = Join-Path $installedNumbatDir 'numbat.exe'
$numbatSpool = Join-Path $env:LOCALAPPDATA 'Themis\numbat\records.ndjson'
$numbatVersion = ''
$configPath = Join-Path $installRoot 'agent.json'
if (-not $DisableNumbat) {
    if (-not $NumbatSourceDir) { $NumbatSourceDir = Join-Path $PSScriptRoot '..\third_party\numbat' }
    $NumbatSourceDir = (Resolve-Path -LiteralPath $NumbatSourceDir).Path
}

New-Item -ItemType Directory -Path $installRoot, $installedRules, $installedBrowserSensorDir -Force | Out-Null
& (Join-Path $PSScriptRoot 'stop-agent.ps1') -ConfigPath $configPath -InstallRoot $installRoot
Copy-Item -LiteralPath $BinaryPath -Destination $installedBinary -Force
Copy-Item -Path (Join-Path $RulesDir '*') -Destination $installedRules -Recurse -Force
Copy-Item -Path (Join-Path $BrowserSensorDir '*') -Destination $installedBrowserSensorDir -Recurse -Force
$browserExtensionId = Get-ThemisUnpackedExtensionId -ManifestPath (Join-Path $installedBrowserSensorDir 'manifest.json')
$browserManifest = Get-Content -LiteralPath (Join-Path $installedBrowserSensorDir 'manifest.json') -Raw | ConvertFrom-Json
foreach ($relativePath in @('dist\service-worker.js', 'dist\content.js', 'dist\navigation-gate.js', 'dist\secure-browsing-content.js', 'dist\search-reputation-content.js', 'dist\pdf.worker.mjs', 'navigation-gate.html', 'navigation-gate.css')) {
    if (-not (Test-Path -LiteralPath (Join-Path $installedBrowserSensorDir $relativePath) -PathType Leaf)) {
        throw "The installed browser sensor package is incomplete: $relativePath"
    }
}
$browserInstructions = @"
Themis Browser Sensor $($browserManifest.version)

Install manually in Chrome and Edge:
1. Open chrome://extensions or edge://extensions.
2. Enable Developer mode.
3. Click Load unpacked.
4. Select: $installedBrowserSensorDir
5. Confirm extension ID: $browserExtensionId

Repeat in each browser that requires Themis protection. Keep this directory in place.
The installer does not write a browser force-install policy in manual mode.
"@
[IO.File]::WriteAllText($browserInstructionsPath, $browserInstructions, [Text.UTF8Encoding]::new($false))
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'start-agent.ps1') -Destination $installedLauncher -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'stop-agent.ps1') -Destination $installedStop -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'install-numbat.ps1') -Destination (Join-Path $installRoot 'install-numbat.ps1') -Force
foreach ($browserScript in @('Install-ThemisManagedBrowser.ps1', 'Remove-ThemisManagedBrowser.ps1', 'Register-ThemisNativeHost.ps1', 'Get-ThemisExtensionId.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\browser-extension\scripts\$browserScript") -Destination (Join-Path $installRoot $browserScript) -Force
}
if (-not $DisableNumbat) {
    New-Item -ItemType Directory -Path $installedNumbatDir -Force | Out-Null
    Copy-Item -Path (Join-Path $NumbatSourceDir '*') -Destination $installedNumbatDir -Recurse -Force
    $numbatVersion = (& $installedNumbatBinary --version | Select-Object -First 1)
}

$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$tokenBytes = New-Object byte[] 32
$rng.GetBytes($tokenBytes)
$apiToken = ($tokenBytes | ForEach-Object { $_.ToString('x2') }) -join ''
$rng.Dispose()

$arguments = @(New-ThemisAgentArguments -RulesDir $installedRules -Mode $Mode -ClipboardSensor:$ClipboardSensor -USBSensor:$USBSensor)
$proxyBackup = $null
$gatewayCAThumbprint = ''
if (-not $DisableBrowserMediation) {
    if (-not $GatewayProxy) { throw 'A central Themis gateway proxy URL is required.' }
    $gatewayUri = [Uri]$GatewayProxy
    if ($gatewayUri.Scheme -ne 'http' -or -not $gatewayUri.Host -or $gatewayUri.Port -le 0) { throw 'Gateway proxy must be an explicit HTTP proxy URL.' }
    if (-not $ManagementUrl) { throw 'Management URL is required to obtain the gateway CA.' }
    $tlsDir = Join-Path $installRoot 'tls'
    $caCert = Join-Path $tlsDir 'gateway-ca.pem'
    New-Item -ItemType Directory -Path $tlsDir -Force | Out-Null
    # Remove the retired endpoint-local CA; its private key is never copied to
    # the gateway. The centrally provisioned public CA is authenticated below.
    if (Test-Path (Join-Path $tlsDir 'ca.pem')) {
        & certutil.exe -delstore ROOT 'Themis Endpoint' | Out-Null
        Remove-Item -LiteralPath (Join-Path $tlsDir 'ca.pem'), (Join-Path $tlsDir 'ca-key.pem') -Force -ErrorAction SilentlyContinue
    }
    $managementBase = ([Uri]$ManagementUrl).GetLeftPart([System.UriPartial]::Authority)
    Invoke-WebRequest -Uri "$managementBase/api/gateway/ca" -Headers $managementAdminHeaders -OutFile $caCert
    $gatewayCA = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($caCert)
    if ($gatewayCA.Subject -notmatch 'Themis Central AI Gateway') { throw 'The downloaded gateway CA has an unexpected identity.' }
    $gatewayCAThumbprint = $gatewayCA.Thumbprint
    & certutil.exe -addstore -f ROOT $caCert | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to trust the central Themis gateway CA.' }
    $arguments += @('--gateway-proxy', $GatewayProxy)

    $internetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $currentProxy = Get-ItemProperty -Path $internetSettings
    if (Test-Path $configPath) {
        $previousConfig = Get-Content $configPath -Raw | ConvertFrom-Json
        if ($previousConfig.proxy_backup -and ($currentProxy.ProxyServer -eq '127.0.0.1:8888' -or $currentProxy.ProxyServer -eq "$($gatewayUri.Host):$($gatewayUri.Port)")) {
            $proxyBackup = [ordered]@{
                ProxyEnable = [int]$previousConfig.proxy_backup.ProxyEnable
                ProxyServer = [string]$previousConfig.proxy_backup.ProxyServer
                ProxyOverride = [string]$previousConfig.proxy_backup.ProxyOverride
            }
        }
    }
    if ($null -eq $proxyBackup) { $proxyBackup = [ordered]@{
        ProxyEnable = [int]$currentProxy.ProxyEnable
        ProxyServer = [string]$currentProxy.ProxyServer
        ProxyOverride = [string]$currentProxy.ProxyOverride
    } }
    $overrides = @('localhost', '127.0.0.1', '<local>', ([Uri]$ManagementUrl).Host)
    Set-ItemProperty -Path $internetSettings -Name ProxyEnable -Value 1
    Set-ItemProperty -Path $internetSettings -Name ProxyServer -Value "$($gatewayUri.Host):$($gatewayUri.Port)"
    Set-ItemProperty -Path $internetSettings -Name ProxyOverride -Value (($overrides | Select-Object -Unique) -join ';')
    Write-Output "Central Pipelock mediation enabled through $GatewayProxy. No local Pipelock listener was started."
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
    Invoke-WebRequest -Uri $updateKeyUri -Headers $managementAdminHeaders -OutFile $updateKeyPath
    if (-not (Test-Path $updateKeyPath)) { throw 'Unable to provision the signed agent update key.' }
    $arguments += @('--update-public-key', $updateKeyPath)
}

$config = [ordered]@{
    binary_path = $installedBinary
    api_token = $apiToken
    management_token = $ManagementToken
    management_ca_file = $env:THEMIS_MANAGEMENT_CA_FILE
    management_cert_file = $env:THEMIS_MANAGEMENT_CERT_FILE
    management_key_file = $env:THEMIS_MANAGEMENT_KEY_FILE
    management_tls_server_name = $env:THEMIS_MANAGEMENT_TLS_SERVER_NAME
    management_require_https = $env:THEMIS_MANAGEMENT_REQUIRE_HTTPS
    guardrail_token = $ManagementToken
    proxy_backup = $proxyBackup
    gateway_ca_thumbprint = $gatewayCAThumbprint
    arguments = $arguments
}
if (-not $DisableNumbat) {
    $config['numbat_spool'] = $numbatSpool
    $config['numbat_version'] = $numbatVersion
}
$config | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath -Encoding UTF8

# Protect the local API token and agent configuration.
& icacls.exe $installRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to secure the Themis installation directory.' }
& icacls.exe $installedBrowserSensorDir /grant:r '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to grant browsers read access to the unpacked extension.' }
& icacls.exe $browserInstructionsPath /grant:r '*S-1-5-32-545:R' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to grant users access to browser installation instructions.' }
if (-not [string]::IsNullOrWhiteSpace($env:THEMIS_ACTIVATION_TOKEN)) {
    if (-not $ManagementUrl) { throw 'Management URL is required for SIC endpoint enrollment.' }
    $env:THEMIS_SIC_IDENTITY_FILE = Join-Path $installRoot 'sic-identity.json'
    try {
        & $installedBinary enroll --management-url $ManagementUrl --identity-file $env:THEMIS_SIC_IDENTITY_FILE | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Themis SIC endpoint enrollment failed.' }
        Write-Output 'Themis SIC endpoint trust established with a per-endpoint identity key.'
    } finally {
        Remove-Item Env:THEMIS_ACTIVATION_TOKEN -ErrorAction SilentlyContinue
        Remove-Item Env:THEMIS_SIC_IDENTITY_FILE -ErrorAction SilentlyContinue
    }
}
if (-not $DisableNumbat) {
    & icacls.exe $installedNumbatDir /grant:r "$($identity.Name):(OI)(CI)RX" | Out-Null
    try {
        & (Join-Path $PSScriptRoot 'install-numbat.ps1') -NumbatBinary $installedNumbatBinary -SpoolPath $numbatSpool -Action Install
    } catch {
        Write-Warning "Themis installed, but Numbat hook setup is degraded: $($_.Exception.Message)"
    }
}

# Tray icons require an interactive desktop, not a SYSTEM startup session.
$taskName = 'Themis Agent'
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$installedLauncher`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings -Description 'Themis tray icon and local AI endpoint inspection API' | Out-Null
if ($Start) { Start-ScheduledTask -TaskName $taskName }
if ($ManagementUrl) {
    & (Join-Path $installRoot 'Install-ThemisManagedBrowser.ps1') -ManagementUrl $ManagementUrl -ManagementToken $ManagementToken -AgentBinary $installedBinary -ManualInstall -UnpackedDir $installedBrowserSensorDir
}

Write-Host "Themis installed at $installRoot"
Write-Host "Local API token and arguments: $configPath"
Write-Host "Manual browser sensor installation: $browserInstructionsPath"
Write-Host "Load unpacked from: $installedBrowserSensorDir"
Write-Host 'Coverage requires an explicitly configured mediation or inspection path.'
Write-Host "Setup log: $setupLogDir\setup.log"
if ($transcriptStarted) { Stop-Transcript | Out-Null }
