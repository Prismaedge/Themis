[CmdletBinding()]
param(
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this uninstaller from an elevated PowerShell session.'
}

$taskName = 'Themis Agent'
$installRoot = Join-Path $env:ProgramData 'Themis'
$stopScript = Join-Path $installRoot 'stop-agent.ps1'
if (Test-Path -LiteralPath $stopScript) {
    & $stopScript -TaskName $taskName -ConfigPath (Join-Path $installRoot 'agent.json') -InstallRoot $installRoot
} else {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
}
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Write-Host 'Themis startup task and running agent stopped.'

$managedBrowserRemoval = Join-Path $installRoot 'Remove-ThemisManagedBrowser.ps1'
if (Test-Path -LiteralPath $managedBrowserRemoval) {
    & $managedBrowserRemoval
}

$configPath = Join-Path $installRoot 'agent.json'
if (Test-Path $configPath) {
    $config = Get-Content $configPath -Raw | ConvertFrom-Json
    if ($config.gateway_ca_thumbprint) {
        & certutil.exe -delstore ROOT $config.gateway_ca_thumbprint | Out-Null
        Write-Host 'Themis central gateway CA removed from this machine.'
    }
    if ($null -ne $config.proxy_backup) {
        $internetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        Set-ItemProperty -Path $internetSettings -Name ProxyEnable -Value ([int]$config.proxy_backup.ProxyEnable)
        Set-ItemProperty -Path $internetSettings -Name ProxyServer -Value ([string]$config.proxy_backup.ProxyServer)
        Set-ItemProperty -Path $internetSettings -Name ProxyOverride -Value ([string]$config.proxy_backup.ProxyOverride)
        Write-Host 'Previous Windows proxy settings restored.'
    }
}

$numbatBinary = Join-Path $installRoot 'numbat\numbat.exe'
$numbatUninstaller = Join-Path $installRoot 'install-numbat.ps1'
$numbatSpool = Join-Path $env:LOCALAPPDATA 'Themis\numbat\records.ndjson'
if ((Test-Path -LiteralPath $numbatBinary) -and (Test-Path -LiteralPath $numbatUninstaller)) {
    try { & $numbatUninstaller -NumbatBinary $numbatBinary -SpoolPath $numbatSpool -Action Uninstall }
    catch { Write-Warning 'Numbat hook cleanup did not complete cleanly.' }
}

if ($RemoveData) {
    if (Test-Path -LiteralPath $installRoot) {
        Remove-Item -LiteralPath $installRoot -Recurse -Force
        Write-Host "Removed $installRoot"
    }
    $numbatData = Split-Path -Parent $numbatSpool
    if (Test-Path -LiteralPath $numbatData) { Remove-Item -LiteralPath $numbatData -Recurse -Force }
} else {
    Write-Host 'Binary, rules, and protected configuration were retained.'
}
