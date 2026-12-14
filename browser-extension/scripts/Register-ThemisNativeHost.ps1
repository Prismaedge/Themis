[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-p]{32}$')]
    [string]$ExtensionId,
    [Parameter(Mandatory = $true)]
    [string]$LocalApiTokenFile,
    [ValidatePattern('^127\.0\.0\.1:[0-9]+$')]
    [string]$Listen = '127.0.0.1:8765',
    [string]$AgentBinary = "$env:ProgramData\Themis\themis-agent.exe",
    [string]$ConfigRoot = "$env:LOCALAPPDATA\Themis",
    [string]$InstallRoot = "$env:LOCALAPPDATA\Themis",
    [string]$ManagementBase = ''
)

$ErrorActionPreference = 'Stop'

function Copy-ThemisNativeHostBinary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AgentBinary,
        [Parameter(Mandatory = $true)][string]$NativeBinary
    )

    $source = (Resolve-Path -LiteralPath $AgentBinary -ErrorAction Stop).Path
    $target = [IO.Path]::GetFullPath($NativeBinary)
    if (Test-Path -LiteralPath $target -PathType Leaf) {
        $target = (Resolve-Path -LiteralPath $target -ErrorAction Stop).Path
    }

    $processes = @(Get-CimInstance Win32_Process -Filter "Name='themis-native-host.exe'" -ErrorAction Stop)
    foreach ($process in $processes) {
        $candidate = $process.ExecutablePath
        if (-not $candidate) { continue }
        try { $candidate = [IO.Path]::GetFullPath($candidate) } catch { continue }
        if (-not [StringComparer]::OrdinalIgnoreCase.Equals($candidate, $target)) { continue }

        Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
        Wait-Process -Id $process.ProcessId -Timeout 10 -ErrorAction SilentlyContinue
        $remainingProcess = Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue
        if ($remainingProcess -and -not $remainingProcess.HasExited) {
            throw "The existing Themis native host did not stop: $target"
        }
    }

    Copy-Item -LiteralPath $source -Destination $target -Force -ErrorAction Stop
}

if ($MyInvocation.InvocationName -eq '.') { return }

$resolvedTokenFile = $null
try {
    if (-not (Test-Path -LiteralPath $AgentBinary -PathType Leaf)) { throw "Themis agent binary is unavailable: $AgentBinary" }
    $resolvedTokenFile = (Resolve-Path -LiteralPath $LocalApiTokenFile -ErrorAction Stop).Path
    $apiToken = (Get-Content -LiteralPath $resolvedTokenFile -Raw).Trim()
    if ($apiToken.Length -lt 16 -or $apiToken.Length -gt 256) { throw 'Local API token length is invalid.' }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $dataRoot = $ConfigRoot
    New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
    $configPath = Join-Path $dataRoot 'browser-sensor.json'
    $config = [ordered]@{ listen = $Listen; api_token = $apiToken } | ConvertTo-Json
    [IO.File]::WriteAllText($configPath, $config, [Text.UTF8Encoding]::new($false))
    if ($ManagementBase) {
        $policyState = [ordered]@{ extension_id = $ExtensionId; management_base = $ManagementBase } | ConvertTo-Json
        [IO.File]::WriteAllText((Join-Path $dataRoot 'managed-browser-policy.json'), $policyState, [Text.UTF8Encoding]::new($false))
    }

    & icacls.exe $dataRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' "$($identity.Name):(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to restrict the native-host configuration directory.' }

    $nativeBinary = Join-Path $InstallRoot 'themis-native-host.exe'
    Copy-ThemisNativeHostBinary -AgentBinary $AgentBinary -NativeBinary $nativeBinary
    $nativeManifestPath = Join-Path $dataRoot 'com.prismaedge.themis.json'
    $manifest = [ordered]@{
        name = 'com.prismaedge.themis'
        description = 'Themis Browser Sensor'
        path = $nativeBinary
        type = 'stdio'
        allowed_origins = @("chrome-extension://$ExtensionId/")
    } | ConvertTo-Json
    [IO.File]::WriteAllText($nativeManifestPath, $manifest, [Text.UTF8Encoding]::new($false))

    $hostName = 'com.prismaedge.themis'
    $registrations = @(
        "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$hostName",
        "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$hostName"
    )
    foreach ($keyPath in $registrations) {
        New-Item -Path $keyPath -Force | Out-Null
        Set-ItemProperty -Path $keyPath -Name '(Default)' -Value $nativeManifestPath
    }
    Write-Output "Themis native host registered for Chrome and Edge. Local configuration: $configPath"
} finally {
    if ($resolvedTokenFile) {
        Remove-Item -LiteralPath $resolvedTokenFile -Force -ErrorAction SilentlyContinue
    }
}
