[CmdletBinding()]
param(
    [string]$ExtensionId = '',
    [string]$RegistryRoot = 'HKCU:\Software\Policies',
    [string]$ConfigRoot = "$env:LOCALAPPDATA\Themis"
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Install-ThemisManagedBrowser.ps1')

function Remove-ThemisManagedBrowserPolicy {
    param(
        [Parameter(Mandatory = $true)][ValidatePattern('^[a-p]{32}$')][string]$ExtensionId,
        [string]$RegistryRoot = 'HKCU:\Software\Policies',
        [string]$ManagementBase = ''
    )
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $RegistryRoot "$browser\ExtensionInstallForcelist"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $entries = @((Get-ItemProperty -Path $path).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })
        foreach ($entry in $entries) {
            if ([string]$entry.Value -like "$ExtensionId;*" -or [string]$entry.Value -like "$ExtensionId@*") {
                Remove-ItemProperty -Path $path -Name $entry.Name -ErrorAction Stop
            }
        }
    }
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $allowPath = Join-Path $RegistryRoot "$browser\ExtensionInstallAllowlist"
        if (Test-Path -LiteralPath $allowPath) {
            $entries = @((Get-ItemProperty -Path $allowPath).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -eq $ExtensionId })
            foreach ($entry in $entries) { Remove-ItemProperty -Path $allowPath -Name $entry.Name -ErrorAction Stop }
        }
        if ($ManagementBase) {
            $sourcePath = Join-Path $RegistryRoot "$browser\ExtensionInstallSources"
            $source = $ManagementBase.TrimEnd('/') + '/*'
            if (Test-Path -LiteralPath $sourcePath) {
                $entries = @((Get-ItemProperty -Path $sourcePath).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -eq $source })
                foreach ($entry in $entries) { Remove-ItemProperty -Path $sourcePath -Name $entry.Name -ErrorAction Stop }
            }
        }
    }
}

function Remove-ThemisNativeRegistration {
    param(
        [Parameter(Mandatory = $true)][string]$ExtensionId,
        [string]$ConfigRoot = "$env:LOCALAPPDATA\Themis"
    )
    $manifestPath = Join-Path $ConfigRoot 'com.prismaedge.themis.json'
    if (-not (Test-Path -LiteralPath $manifestPath)) { return }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if (@($manifest.allowed_origins) -notcontains "chrome-extension://$ExtensionId/") { return }
    foreach ($keyPath in @(
        'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.prismaedge.themis',
        'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.prismaedge.themis'
    )) {
        if ((Get-ItemPropertyValue -Path $keyPath -Name '(Default)' -ErrorAction SilentlyContinue) -eq $manifestPath) {
            Remove-Item -LiteralPath $keyPath -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $ConfigRoot 'themis-native-host.exe') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $ConfigRoot 'browser-sensor.json') -Force -ErrorAction SilentlyContinue
}

if ($MyInvocation.InvocationName -eq '.') { return }
if (-not $ExtensionId) {
    $manifestPath = Join-Path $ConfigRoot 'com.prismaedge.themis.json'
    if (Test-Path -LiteralPath $manifestPath) {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        $origin = @($manifest.allowed_origins) | Select-Object -First 1
        if ($origin -match '^chrome-extension://([a-p]{32})/$') { $ExtensionId = $Matches[1] }
    }
}
if ($ExtensionId) {
    $managementBase = ''
    $policyStatePath = Join-Path $ConfigRoot 'managed-browser-policy.json'
    if (Test-Path -LiteralPath $policyStatePath -PathType Leaf) {
        $policyState = Get-Content -LiteralPath $policyStatePath -Raw | ConvertFrom-Json
        $managementBase = [string]$policyState.management_base
    }
    Remove-ThemisManagedBrowserPolicy -ExtensionId $ExtensionId -RegistryRoot $RegistryRoot -ManagementBase $managementBase
    Remove-ThemisNativeRegistration -ExtensionId $ExtensionId -ConfigRoot $ConfigRoot
    Write-Output 'Themis managed browser policy and matching native-host registration removed.'
}
