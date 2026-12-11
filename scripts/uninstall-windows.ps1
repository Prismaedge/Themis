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
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Write-Host 'Themis startup task removed.'

$configPath = Join-Path $env:ProgramData 'Themis\agent.json'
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

if ($RemoveData) {
    $installRoot = Join-Path $env:ProgramData 'Themis'
    if (Test-Path -LiteralPath $installRoot) {
        Remove-Item -LiteralPath $installRoot -Recurse -Force
        Write-Host "Removed $installRoot"
    }
} else {
    Write-Host 'Binary, rules, and protected configuration were retained.'
}
