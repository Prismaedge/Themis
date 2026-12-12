[CmdletBinding()]
param(
    [string]$ISCC = 'ISCC.exe',
    [string]$SignTool = 'signtool.exe',
    [string]$Go = 'go',
    [string]$CertificateSubject = 'Themis Test Code Signing',
    [string]$ManagementUrl = 'http://10.128.1.93:8080/api/events',
    [string]$PresidioUrl = 'http://10.128.1.93:5002',
    [string]$GuardrailUrl = 'http://10.128.1.93:9081/evaluate',
    [string]$FirewallUrl = 'http://10.128.1.93:9090/api/events',
    [string]$GatewayProxy = 'http://10.128.1.93:8888',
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
New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

Push-Location (Join-Path $repo 'agent')
try {
    & $Go build -trimpath -o $binary ./cmd/themis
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
    & $SignTool sign /fd SHA256 /n $CertificateSubject $binary
    if ($LASTEXITCODE -ne 0) { throw 'Themis agent signing failed.' }
    & $SignTool sign /fd SHA256 /n $CertificateSubject $numbatBinary
    if ($LASTEXITCODE -ne 0) { throw 'Numbat sidecar signing failed.' }
}
$numbatHash = (Get-FileHash $numbatBinary -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath (Join-Path $numbatDir 'SHA256SUMS') -Value "$numbatHash  numbat.exe" -Encoding ascii

$script = Join-Path $repo 'installer\themis.iss'
$clipboardSensorEnabled = if ($EnableClipboardSensor) { 'true' } else { 'false' }
$usbSensorEnabled = if ($EnableUSBSensor) { 'true' } else { 'false' }
$packageSuffix = if ($EnableClipboardSensor -or $EnableUSBSensor) { '-NativeSensors' } else { '' }
& $ISCC "/DThemisDefaultManagementUrl=$ManagementUrl" "/DThemisDefaultPresidioUrl=$PresidioUrl" "/DThemisDefaultGuardrailUrl=$GuardrailUrl" "/DThemisDefaultFirewallUrl=$FirewallUrl" "/DThemisDefaultGatewayProxy=$GatewayProxy" "/DThemisEnableClipboardSensor=$clipboardSensorEnabled" "/DThemisEnableUSBSensor=$usbSensorEnabled" "/DThemisPackageSuffix=$packageSuffix" $script
if ($LASTEXITCODE -ne 0) { throw 'Themis installer compilation failed.' }

$setup = Join-Path $outputDir "Themis-Endpoint-Agent-0.1.18-Windows-x64$packageSuffix.exe"
if (-not $SkipSigning) {
    & $SignTool sign /fd SHA256 /n $CertificateSubject $setup
    if ($LASTEXITCODE -ne 0) { throw 'Themis installer signing failed.' }
    Get-AuthenticodeSignature $binary, $numbatBinary, $setup | Select-Object Path, Status, SignerCertificate
}
Write-Output "Installer created: $setup"
