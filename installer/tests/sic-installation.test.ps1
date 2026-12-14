$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$installPath = Join-Path $repo 'scripts\install-windows.ps1'
$install = Get-Content -LiteralPath $installPath -Raw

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
