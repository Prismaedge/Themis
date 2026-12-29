[CmdletBinding()]
param(
    [string]$ISCC = 'ISCC.exe',
    [string]$SignTool = 'signtool.exe',
    [string]$Go = 'go',
    [string]$Version = '0.1.30',
    [string]$CertificateSubject = 'Themis Test Code Signing',
    [string]$ManagementUrl = 'https://10.128.1.93:18443/api/events',
    [string]$PresidioUrl = 'http://10.128.1.93:5003',
    [string]$GuardrailUrl = 'http://10.128.1.93:9082/evaluate',
    [string]$FirewallUrl = 'http://10.128.1.93:9091/api/events',
    [string]$GatewayProxy = 'http://10.128.1.93:8889',
    [switch]$CreateTestCertificate,
    [switch]$EnableClipboardSensor,
    [switch]$EnableUSBSensor,
    [switch]$SkipSigning
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$outputDir = Join-Path $repo 'installer\output'
$binary = Join-Path $repo 'agent\themis-agent.exe'
$numbatDir = Join-Path $repo 'third_party\numbat'
$numbatBinary = Join-Path $numbatDir 'numbat.exe'
$browserSensorDir = Join-Path $repo 'browser-extension\unpacked'
. (Join-Path $repo 'browser-extension\scripts\Get-ThemisExtensionId.ps1')
$browserExtensionId = Get-ThemisUnpackedExtensionId -ManifestPath (Join-Path $browserSensorDir 'manifest.json')
$browserManifest = Get-Content -LiteralPath (Join-Path $browserSensorDir 'manifest.json') -Raw | ConvertFrom-Json
foreach ($relativePath in @('dist\service-worker.js', 'dist\content.js', 'dist\navigation-gate.js', 'dist\secure-browsing-content.js', 'dist\search-reputation-content.js', 'dist\pdf.worker.mjs', 'navigation-gate.html', 'navigation-gate.css')) {
    if (-not (Test-Path -LiteralPath (Join-Path $browserSensorDir $relativePath) -PathType Leaf)) { throw "The unpacked browser sensor is incomplete: $relativePath" }
}
$forbiddenBrowserFiles = @(Get-ChildItem -LiteralPath $browserSensorDir -Recurse -File | Where-Object { $_.Name -like '*fixture*' -or $_.Name -like '*private*' -or $_.Extension -in @('.pem', '.key', '.ps1') })
if ($forbiddenBrowserFiles.Count) { throw 'The unpacked browser sensor contains non-production files.' }
Write-Output "Bundling unpacked Themis Browser Sensor $($browserManifest.version) with extension ID $browserExtensionId"
New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

Push-Location (Join-Path $repo 'agent')
try {
    & $Go build -trimpath -ldflags '-s -w' -o $binary ./cmd/themis
    if ($LASTEXITCODE -ne 0) { throw 'Themis agent build failed.' }
} finally {
    Pop-Location
}

if (-not $SkipSigning) {
    if ($CreateTestCertificate) {
        $certificate = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -EQ "CN=$CertificateSubject" | Select-Object -First 1
        if (-not $certificate) {
            $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertificateSubject" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2) -KeyExportPolicy NonExportable
        }
        Export-Certificate -Cert $certificate -FilePath (Join-Path $outputDir 'Themis-Test-Code-Signing.cer') | Out-Null
    }
    if (-not $certificate) {
        $certificate = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -EQ "CN=$CertificateSubject" | Select-Object -First 1
    }
    function Invoke-ThemisSigning([string]$Path) {
        $signToolCommand = Get-Command $SignTool -ErrorAction SilentlyContinue
        if ($signToolCommand) {
            & $SignTool sign /fd SHA256 /n $CertificateSubject $Path
            if ($LASTEXITCODE -ne 0) { throw "Signing failed: $Path" }
            return
        }
        if (-not $certificate) { throw "No signing certificate found: $CertificateSubject" }
        $signature = Set-AuthenticodeSignature -FilePath $Path -Certificate $certificate -HashAlgorithm SHA256
        $testTrustWarning = $CreateTestCertificate -and $signature.SignerCertificate -and $signature.StatusMessage -like '*root certificate which is not trusted*'
        if ($signature.Status -ne 'Valid' -and -not $testTrustWarning) { throw "Signing failed for ${Path}: $($signature.StatusMessage)" }
    }
    Invoke-ThemisSigning $binary
    Invoke-ThemisSigning $numbatBinary
}
$numbatHash = (Get-FileHash $numbatBinary -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath (Join-Path $numbatDir 'SHA256SUMS') -Value "$numbatHash  numbat.exe" -Encoding ascii

$script = Join-Path $repo 'installer\themis.iss'
$clipboardSensorEnabled = if ($EnableClipboardSensor) { 'true' } else { 'false' }
$usbSensorEnabled = if ($EnableUSBSensor) { 'true' } else { 'false' }
$packageSuffix = if ($EnableClipboardSensor -or $EnableUSBSensor) { '-NativeSensors' } else { '' }
$agentSignCheck = if ($SkipSigning) { '' } else { 'signcheck' }
& $ISCC "/DThemisAppVersion=$Version" "/DThemisDefaultManagementUrl=$ManagementUrl" "/DThemisDefaultPresidioUrl=$PresidioUrl" "/DThemisDefaultGuardrailUrl=$GuardrailUrl" "/DThemisDefaultFirewallUrl=$FirewallUrl" "/DThemisDefaultGatewayProxy=$GatewayProxy" "/DThemisEnableClipboardSensor=$clipboardSensorEnabled" "/DThemisEnableUSBSensor=$usbSensorEnabled" "/DThemisPackageSuffix=$packageSuffix" "/DThemisAgentSignCheck=$agentSignCheck" $script
if ($LASTEXITCODE -ne 0) { throw 'Themis installer compilation failed.' }

$setup = Join-Path $outputDir "Themis-Endpoint-Agent-$Version-Windows-x64$packageSuffix.exe"
if (-not $SkipSigning) {
    Invoke-ThemisSigning $setup
    Get-AuthenticodeSignature $binary, $numbatBinary, $setup | Select-Object Path, Status, SignerCertificate
}
Write-Output "Installer created: $setup"
