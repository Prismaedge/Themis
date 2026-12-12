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
        [string]$RegistryRoot = 'HKCU:\Software\Policies'
    )
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $RegistryRoot "$browser\ExtensionInstallForcelist"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $current = (Get-ItemProperty -Path $path).ThemisBrowserSensor
        if ([string]$current -like "$ExtensionId;*" -or [string]$current -like "$ExtensionId@*") {
            Remove-ItemProperty -Path $path -Name 'ThemisBrowserSensor' -ErrorAction Stop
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
    Remove-ThemisManagedBrowserPolicy -ExtensionId $ExtensionId -RegistryRoot $RegistryRoot
    Remove-ThemisNativeRegistration -ExtensionId $ExtensionId -ConfigRoot $ConfigRoot
    Write-Output 'Themis managed browser policy and matching native-host registration removed.'
}
