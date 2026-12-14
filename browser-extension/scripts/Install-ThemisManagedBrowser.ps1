[CmdletBinding()]
param(
    [string]$ManagementUrl = '',
    [string]$ManagementToken = '',
    [string]$AgentBinary = "$env:ProgramData\Themis\themis-agent.exe",
    [string]$UnpackedDir = '',
    [switch]$ManualInstall
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Get-ThemisExtensionId.ps1')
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
    $previous = @()
    try {
        foreach ($target in $targets) {
            if (-not (Test-Path -LiteralPath $target.Path)) { New-Item -Path $target.Path -Force | Out-Null }
            $properties = @((Get-ItemProperty -Path $target.Path).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })
            $themisEntries = @($properties | Where-Object { $_.Value -like "$($Policy.ExtensionId);*" -or $_.Value -like "$($Policy.ExtensionId)@*" })
            $unrelatedEntries = @($properties | Where-Object { $_.Value -notlike "$($Policy.ExtensionId);*" -and $_.Value -notlike "$($Policy.ExtensionId)@*" })
            $previous += $themisEntries
            $nextName = 1
            while ($unrelatedEntries.Name -contains [string]$nextName) { $nextName++ }
            foreach ($entry in $themisEntries) {
                Remove-ItemProperty -Path $target.Path -Name $entry.Name -ErrorAction Stop
            }
            Set-ItemProperty -Path $target.Path -Name ([string]$nextName) -Value $target.Value
        }
    } catch {
        foreach ($target in $targets) {
            $current = @((Get-ItemProperty -Path $target.Path).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -eq $target.Value })
            foreach ($entry in $current) { Remove-ItemProperty -Path $target.Path -Name $entry.Name -ErrorAction SilentlyContinue }
        }
        foreach ($entry in $previous) {
            Set-ItemProperty -Path $entry.PSPath -Name $entry.Name -Value $entry.Value -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Get-ThemisBrowserManagementTrust {
    $partOfDomain = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
    $status = dsregcmd.exe /status 2>$null
    $mdm = [bool]($status | Select-String -Pattern '^\s*MDMUrl\s*:\s*\S+' | Select-Object -First 1)
    $trusted = $partOfDomain -or $mdm
    $reason = if ($trusted) { 'recognized enterprise device management' } else { 'unmanaged Windows device' }
    return [PSCustomObject]@{ IsTrusted = $trusted; Reason = $reason }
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
if (-not $ManagementUrl -or -not $ManagementToken) { throw 'Management URL and access token are required for browser sensor registration.' }
if (-not $ManualInstall) {
    $trust = Get-ThemisBrowserManagementTrust
    if (-not $trust.IsTrusted) {
        throw 'Self-hosted silent browser installation requires trusted device management (AD/MDM) or a store-hosted extension. Chrome rejects assisted self-signed CRX installation on unmanaged devices with CRX_REQUIRED_PROOF_MISSING.'
    }
}
$metadataUri = ([Uri]$ManagementUrl).GetLeftPart([System.UriPartial]::Authority) + '/api/browser-sensor/metadata'
$metadata = Invoke-RestMethod -Uri $metadataUri -Headers $managementAdminHeaders -Method Get
$policy = Resolve-ThemisBrowserPolicy -Metadata $metadata -ManagementBase $ManagementUrl
if ($ManualInstall) {
    if (-not $UnpackedDir) { throw 'Manual browser sensor installation requires the unpacked package directory.' }
    $unpackedManifest = Join-Path $UnpackedDir 'manifest.json'
    $unpackedId = Get-ThemisUnpackedExtensionId -ManifestPath $unpackedManifest
    if ($unpackedId -ne $policy.ExtensionId) { throw "The unpacked extension ID $unpackedId does not match Management extension $($policy.ExtensionId)." }
}
$localRoot = Join-Path $env:LOCALAPPDATA 'Themis'
New-Item -ItemType Directory -Path $localRoot -Force | Out-Null
$agentConfigPath = Join-Path $env:ProgramData 'Themis\agent.json'
$agentConfig = Get-Content -LiteralPath $agentConfigPath -Raw | ConvertFrom-Json
$localApiToken = [string]$agentConfig.api_token
if ($localApiToken.Length -lt 16) { throw 'The Themis local API token is unavailable.' }
$tokenFile = Join-Path $localRoot ("native-token-" + [Guid]::NewGuid().ToString('N'))
try {
    [IO.File]::WriteAllText($tokenFile, $localApiToken, [Text.UTF8Encoding]::new($false))
    & (Join-Path $PSScriptRoot 'Register-ThemisNativeHost.ps1') -ExtensionId $policy.ExtensionId -LocalApiTokenFile $tokenFile -AgentBinary $AgentBinary -ConfigRoot $localRoot -InstallRoot $localRoot -ManagementBase ([Uri]$ManagementUrl).GetLeftPart([System.UriPartial]::Authority)
    if ($ManualInstall) {
        Write-Output "Themis native host registered for manually installed extension $($policy.ExtensionId). Load the unpacked production package from $UnpackedDir in Chrome and Edge; no browser force-install policy was written."
    } else {
        Set-ThemisManagedBrowserPolicy -Policy $policy
        Write-Output "Themis managed browser sensor registered for Chrome and Edge with extension $($policy.ExtensionId); managed CRX installation will occur on the next browser launch."
    }
} finally {
    Remove-Item -LiteralPath $tokenFile -Force -ErrorAction SilentlyContinue
}
