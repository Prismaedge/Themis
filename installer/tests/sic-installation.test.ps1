$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$installPath = Join-Path $repo 'scripts\install-windows.ps1'
$install = Get-Content -LiteralPath $installPath -Raw
$build = Get-Content -LiteralPath (Join-Path $repo 'scripts\build-windows-installer.ps1') -Raw

if (-not $build.Contains("[string]`$ManagementUrl = 'https://10.128.1.93:18443/api/events'")) {
    throw 'The packaged Management URL must default to the working HTTPS SIC endpoint.'
}

. (Join-Path $repo 'scripts\agent-arguments.ps1')
foreach ($valid in @('https://10.128.1.93:18443/api/events', 'http://localhost:8787/api/events', 'http://127.0.0.1:8787/api/events', 'http://[::1]:8787/api/events')) {
    Assert-ThemisManagementURL -Url $valid
}
foreach ($invalid in @('http://10.128.1.93:8081/api/events', 'https://user:password@example.com/api/events', 'relative-url')) {
    $rejected = $false
    try { Assert-ThemisManagementURL -Url $invalid } catch { $rejected = $true }
    if (-not $rejected) { throw "Unsafe Management URL was accepted: $invalid" }
}
$assertionIndex = $install.IndexOf('Assert-ThemisManagementURL -Url $ManagementUrl')
$stopIndex = $install.IndexOf("& (Join-Path `$PSScriptRoot 'stop-agent.ps1')")
if ($assertionIndex -lt 0 -or $stopIndex -lt 0 -or $assertionIndex -gt $stopIndex) {
    throw 'Management URL safety must be checked before the running agent is stopped.'
}

foreach ($required in @(
    'THEMIS_MANAGEMENT_CA_FILE',
    'PRIVATE KEY',
    '2.5.29.19',
    'CertificateAuthority',
    "Cert:\LocalMachine\Root",
    'Import-Certificate'
)) {
    if (-not $install.Contains($required)) { throw "Internal CA installation handling is missing: $required" }
}

$caImportIndex = $install.IndexOf('Import-Certificate')
$gatewayRequestIndex = $install.IndexOf('Invoke-WebRequest -Uri "$managementBase/api/gateway/ca"')
$enrollmentIndex = $install.IndexOf('installedBinary enroll')
if ($caImportIndex -lt 0 -or $gatewayRequestIndex -lt 0 -or $caImportIndex -gt $gatewayRequestIndex) {
    throw 'The internal CA must be trusted before the first PowerShell HTTPS download.'
}
if ($enrollmentIndex -lt 0 -or $caImportIndex -gt $enrollmentIndex) {
    throw 'The internal CA must be trusted before SIC enrollment.'
}
if ($install.Contains('.BasicConstraints')) { throw 'Use CertificateAuthority for X509BasicConstraintsExtension.' }
if ($install -match 'ServerCertificateValidationCallback|ServicePointManager') {
    throw 'Installation must validate the internal CA, not bypass TLS validation.'
}

$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($installPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'install-windows.ps1 has a PowerShell syntax error.' }
Write-Output 'Internal CA installation trust and ordering checks passed.'
