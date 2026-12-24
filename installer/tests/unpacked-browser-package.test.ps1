$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $repoRoot 'browser-extension\scripts\Get-ThemisExtensionId.ps1')

$packageDir = Join-Path $repoRoot 'browser-extension\unpacked'
$manifestPath = Join-Path $packageDir 'manifest.json'
$extensionId = Get-ThemisUnpackedExtensionId -ManifestPath $manifestPath
if ($extensionId -notmatch '^[a-p]{32}$') { throw 'The unpacked production package has an invalid extension identity.' }
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ([int]$manifest.manifest_version -ne 3 -or -not [string]$manifest.key) { throw 'The unpacked production manifest is incomplete.' }
foreach ($relativePath in @('dist\service-worker.js', 'dist\content.js', 'dist\navigation-gate.js', 'dist\secure-browsing-content.js', 'dist\search-reputation-content.js', 'dist\pdf.worker.mjs', 'navigation-gate.html', 'navigation-gate.css', 'assets\icon-128.png')) {
    if (-not (Test-Path -LiteralPath (Join-Path $packageDir $relativePath) -PathType Leaf)) { throw "Missing unpacked runtime file: $relativePath" }
}
$forbidden = @(Get-ChildItem -LiteralPath $packageDir -Recurse -File | Where-Object { $_.Name -like '*fixture*' -or $_.Name -like '*private*' -or $_.Extension -in @('.pem', '.key', '.ps1') })
if ($forbidden.Count) { throw 'The unpacked production package contains forbidden files.' }
$rejected = $false
try { Get-ThemisExtensionIdFromPublicKey -PublicKey 'PRIVATE KEY' | Out-Null } catch { $rejected = $true }
if (-not $rejected) { throw 'Private-key material was accepted by the extension identity helper.' }

$install = Get-Content -LiteralPath (Join-Path $repoRoot 'scripts\install-windows.ps1') -Raw
foreach ($required in @('BrowserSensorDir', "Join-Path `$installRoot 'browser-sensor'", 'Browser-Sensor-Install.txt', '*S-1-5-32-545:(OI)(CI)RX', '-ManualInstall -UnpackedDir $installedBrowserSensorDir')) {
    if (-not $install.Contains($required)) { throw "Endpoint manual browser installation is missing: $required" }
}
$inno = Get-Content -LiteralPath (Join-Path $repoRoot 'installer\themis.iss') -Raw
foreach ($required in @('..\browser-extension\unpacked\*', '{app}\browser-extension\unpacked', 'Load unpacked', '{commonappdata}\Themis\browser-sensor', 'Get-ThemisExtensionId.ps1')) {
    if (-not $inno.Contains($required)) { throw "Inno manual browser installation is missing: $required" }
}
if ($inno.Contains('..\browser-extension\package\*')) { throw 'The installer must not bundle an environment-specific CRX package; Management generates the deployment-signed CRX.' }
$build = Get-Content -LiteralPath (Join-Path $repoRoot 'scripts\build-windows-installer.ps1') -Raw
if (-not $build.Contains('Get-ThemisUnpackedExtensionId')) { throw 'The installer build does not validate the unpacked extension identity.' }
if (-not $build.Contains('*fixture*')) { throw 'The installer build does not reject fixture payloads.' }
Write-Output "Unpacked production browser package and installer wiring passed for extension $extensionId."
