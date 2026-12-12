$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $repoRoot 'browser-extension\scripts\Install-ThemisManagedBrowser.ps1')

$testRoot = Join-Path $env:TEMP ("themis-browser-download-test-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$source = Join-Path $testRoot 'source.crx'
[IO.File]::WriteAllBytes($source, [Text.Encoding]::UTF8.GetBytes('synthetic Themis browser package'))
$expected = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
$script:downloadCalls = 0

function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile)
    $script:downloadCalls += 1
    Copy-Item -LiteralPath $source -Destination $OutFile -Force
}

try {
    $validDestination = Join-Path $testRoot 'valid.crx'
    Receive-ThemisBrowserPackage -PackageUrl 'http://127.0.0.1/browser-sensor/themis-browser-sensor.crx' -Destination $validDestination -ExpectedSha256 $expected
    if (-not (Test-Path -LiteralPath $validDestination)) { throw 'Valid browser package was not downloaded.' }
    if ($script:downloadCalls -ne 1) { throw 'Unexpected browser package download count.' }

    $invalidDestination = Join-Path $testRoot 'invalid.crx'
    $rejected = $false
    try {
        Receive-ThemisBrowserPackage -PackageUrl 'http://127.0.0.1/browser-sensor/themis-browser-sensor.crx' -Destination $invalidDestination -ExpectedSha256 ('0' * 64)
    } catch {
        $rejected = $true
    }
    if (-not $rejected) { throw 'Digest mismatch was accepted.' }
    if (Test-Path -LiteralPath $invalidDestination) { throw 'Mismatched browser package was retained.' }
    Write-Output 'Browser package download and digest verification tests passed.'
} finally {
    Remove-Item Function:\Invoke-WebRequest -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
