[CmdletBinding()]
param(
    [string]$ISCC = 'ISCC.exe',
    [string]$SignTool = 'signtool.exe',
    [string]$Go = 'go',
    [string]$CertificateSubject = 'Atlas Test Code Signing',
    [string]$ManagementUrl = 'http://10.128.1.93:8080/api/events',
    [string]$PresidioUrl = 'http://10.128.1.93:5002',
    [string]$GuardrailUrl = 'http://10.128.1.93:9081/evaluate',
    [string]$FirewallUrl = 'http://10.128.1.93:9090/api/events',
    [string]$GatewayProxy = 'http://10.128.1.93:8888',
    [switch]$CreateTestCertificate,
    [switch]$SkipSigning
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$outputDir = Join-Path $repo 'installer\output'
$binary = Join-Path $repo 'agent\atlas-agent.exe'
New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

Push-Location (Join-Path $repo 'agent')
try {
    & $Go build -trimpath -o $binary ./cmd/atlas
    if ($LASTEXITCODE -ne 0) { throw 'Atlas agent build failed.' }
} finally {
    Pop-Location
}

if (-not $SkipSigning) {
    if ($CreateTestCertificate) {
        $certificate = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -EQ "CN=$CertificateSubject" | Select-Object -First 1
        if (-not $certificate) {
            $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertificateSubject" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2) -KeyExportPolicy NonExportable
        }
        Export-Certificate -Cert $certificate -FilePath (Join-Path $outputDir 'Atlas-Test-Code-Signing.cer') | Out-Null
    }
    & $SignTool sign /fd SHA256 /n $CertificateSubject $binary
    if ($LASTEXITCODE -ne 0) { throw 'Atlas agent signing failed.' }
}

$script = Join-Path $repo 'installer\atlas.iss'
& $ISCC "/DAtlasDefaultManagementUrl=$ManagementUrl" "/DAtlasDefaultPresidioUrl=$PresidioUrl" "/DAtlasDefaultGuardrailUrl=$GuardrailUrl" "/DAtlasDefaultFirewallUrl=$FirewallUrl" "/DAtlasDefaultGatewayProxy=$GatewayProxy" $script
if ($LASTEXITCODE -ne 0) { throw 'Atlas installer compilation failed.' }

$setup = Join-Path $outputDir 'Atlas-Endpoint-Agent-0.1.10-Windows-x64.exe'
if (-not $SkipSigning) {
    & $SignTool sign /fd SHA256 /n $CertificateSubject $setup
    if ($LASTEXITCODE -ne 0) { throw 'Atlas installer signing failed.' }
    Get-AuthenticodeSignature $binary, $setup | Select-Object Path, Status, SignerCertificate
}
Write-Output "Installer created: $setup"
