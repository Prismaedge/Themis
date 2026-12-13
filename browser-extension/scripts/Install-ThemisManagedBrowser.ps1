[CmdletBinding()]
param(
    [string]$ManagementUrl = '',
    [string]$ManagementToken = '',
    [string]$AgentBinary = "$env:ProgramData\Themis\themis-agent.exe"
)

$ErrorActionPreference = 'Stop'
$managementAdminHeaders = @{}
if ($ManagementToken) {
    $managementAdminHeaders.Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("themis:$ManagementToken"))
}

function Resolve-ThemisBrowserPolicy {
    param(
        [Parameter(Mandatory = $true)]$Metadata,
        [Parameter(Mandatory = $true)][string]$ManagementBase
    )
    $id = [string]$Metadata.id
    $version = [string]$Metadata.version
    $sha256 = [string]$Metadata.sha256
    if ($id -notmatch '^[a-p]{32}$') { throw 'Management returned an invalid browser extension identity.' }
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Management returned an invalid browser extension version.' }
    if ($sha256 -notmatch '^[a-f0-9]{64}$') { throw 'Management returned an invalid browser extension digest.' }
    $uri = [Uri]$ManagementBase
    if ($uri.Scheme -notin @('http', 'https') -or $uri.UserInfo) { throw 'Management URL must be HTTP or HTTPS without embedded credentials.' }
    $base = $uri.GetLeftPart([System.UriPartial]::Authority).TrimEnd('/')
    $manifestUrl = "$base/browser-sensor/manifest.xml"
    $value = "$id;$manifestUrl"
    return [PSCustomObject]@{
        ExtensionId = $id
        Version = $version
        Sha256 = $sha256
        ManifestUrl = $manifestUrl
        PackageUrl = "$base/browser-sensor/themis-browser-sensor.crx"
        ChromePolicyValue = $value
        EdgePolicyValue = $value
    }
}

function Set-ThemisManagedBrowserPolicy {
    param(
        [Parameter(Mandatory = $true)]$Policy,
        [string]$RegistryRoot = 'HKCU:\Software\Policies'
    )
    $targets = @(
        @{ Path = (Join-Path $RegistryRoot 'Google\Chrome\ExtensionInstallForcelist'); Value = $Policy.ChromePolicyValue },
        @{ Path = (Join-Path $RegistryRoot 'Microsoft\Edge\ExtensionInstallForcelist'); Value = $Policy.EdgePolicyValue }
    )
    $previous = @{}
    try {
        foreach ($target in $targets) {
            if (-not (Test-Path -LiteralPath $target.Path)) { New-Item -Path $target.Path -Force | Out-Null }
            $previous[$target.Path] = (Get-ItemProperty -Path $target.Path).ThemisBrowserSensor
        }
        foreach ($target in $targets) {
            Set-ItemProperty -Path $target.Path -Name 'ThemisBrowserSensor' -Value $target.Value
        }
    } catch {
        foreach ($target in $targets) {
            if (-not $previous.ContainsKey($target.Path)) { continue }
            if ($null -eq $previous[$target.Path]) {
                Remove-ItemProperty -Path $target.Path -Name 'ThemisBrowserSensor' -ErrorAction SilentlyContinue
            } else {
                Set-ItemProperty -Path $target.Path -Name 'ThemisBrowserSensor' -Value $previous[$target.Path]
            }
        }
        throw
    }
}

function Receive-ThemisBrowserPackage {
    param(
        [Parameter(Mandatory = $true)][string]$PackageUrl,
        [Parameter(Mandatory = $true)][string]$Destination,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256
    )
    if ($ExpectedSha256 -notmatch '^[a-f0-9]{64}$') { throw 'The expected browser package digest is invalid.' }
    Invoke-WebRequest -Uri $PackageUrl -OutFile $Destination
    $actualSha256 = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha256 -ne $ExpectedSha256) {
        Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
        throw 'The downloaded browser package digest does not match Management metadata.'
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }
if (-not $ManagementUrl -or -not $ManagementToken) { throw 'Management URL and access token are required for managed browser installation.' }
$metadataUri = ([Uri]$ManagementUrl).GetLeftPart([System.UriPartial]::Authority) + '/api/browser-sensor/metadata'
$metadata = Invoke-RestMethod -Uri $metadataUri -Headers $managementAdminHeaders -Method Get
$policy = Resolve-ThemisBrowserPolicy -Metadata $metadata -ManagementBase $ManagementUrl
$localRoot = Join-Path $env:LOCALAPPDATA 'Themis'
New-Item -ItemType Directory -Path $localRoot -Force | Out-Null
$agentConfigPath = Join-Path $env:ProgramData 'Themis\agent.json'
$agentConfig = Get-Content -LiteralPath $agentConfigPath -Raw | ConvertFrom-Json
$localApiToken = [string]$agentConfig.api_token
if ($localApiToken.Length -lt 16) { throw 'The Themis local API token is unavailable.' }
$tokenFile = Join-Path $localRoot ("native-token-" + [Guid]::NewGuid().ToString('N'))
try {
    [IO.File]::WriteAllText($tokenFile, $localApiToken, [Text.UTF8Encoding]::new($false))
    & (Join-Path $PSScriptRoot 'Register-ThemisNativeHost.ps1') -ExtensionId $policy.ExtensionId -LocalApiTokenFile $tokenFile -AgentBinary $AgentBinary -ConfigRoot $localRoot -InstallRoot $localRoot
    Set-ThemisManagedBrowserPolicy -Policy $policy
    # The forcelist does not reliably trigger an install in this environment.
    # Fall back to a one-time load-extension at next logon for the initial
    # managed install, using the public key from Management so the extension
    # ID matches the native messaging allowlist.
    $sensorDir = Join-Path $localRoot 'browser-sensor-unpacked'
    New-Item -ItemType Directory -Path $sensorDir -Force | Out-Null
    $crxPath = Join-Path $env:TEMP ("themis-browser-sensor-" + [Guid]::NewGuid().ToString('N') + '.crx')
    Receive-ThemisBrowserPackage -PackageUrl $policy.PackageUrl -Destination $crxPath -ExpectedSha256 $policy.Sha256
    $crxBytes = [IO.File]::ReadAllBytes($crxPath)
    $headerSize = [BitConverter]::ToUInt32($crxBytes, 8)
    $zipOffset = 12 + [int]$headerSize
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    Add-Type -AssemblyName System.IO.Compression
    $zipStream = New-Object System.IO.MemoryStream
    $zipStream.Write($crxBytes, $zipOffset, $crxBytes.Length - $zipOffset)
    $zipStream.Position = 0
    $archive = [IO.Compression.ZipArchive]::new($zipStream, [IO.Compression.ZipArchiveMode]::Read)
    foreach ($entry in $archive.Entries) {
        $destination = Join-Path $sensorDir $entry.FullName
        New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destination, $true)
    }
    $archive.Dispose()
    $zipStream.Dispose()
    $publicKey = Invoke-RestMethod -Uri (([Uri]$ManagementUrl).GetLeftPart([System.UriPartial]::Authority) + '/browser-sensor/public-key') -Headers $managementAdminHeaders -Method Get
    $manifestPath = Join-Path $sensorDir 'manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $manifest | Add-Member -MemberType NoteProperty -Name 'key' -Value $publicKey.public_key -Force
    $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    $runOncePath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    New-Item -Path $runOncePath -Force | Out-Null
    $loadCommand = 'powershell.exe -NoProfile -Command "Start-Process ''C:\Program Files\Google\Chrome\Application\chrome.exe'' -ArgumentList ''--load-extension=' + $sensorDir + '''"'
    Set-ItemProperty -Path $runOncePath -Name 'ThemisBrowserSensor' -Value $loadCommand
    Write-Output "Themis managed browser sensor registered for Chrome and Edge with extension $($policy.ExtensionId); unpacked install staged at next logon."
} finally {
    Remove-Item -LiteralPath $tokenFile -Force -ErrorAction SilentlyContinue
}
