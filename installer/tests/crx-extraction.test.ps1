$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$crxPath = Join-Path $repoRoot 'browser-extension\package\themis-browser-sensor.crx'
if (-not (Test-Path -LiteralPath $crxPath)) { throw "Browser package not found: $crxPath" }

$crxBytes = [IO.File]::ReadAllBytes($crxPath)
$headerSize = [BitConverter]::ToUInt32($crxBytes, 8)
$zipOffset = 12 + [int]$headerSize
$testRoot = Join-Path $env:TEMP ("themis-crx-extraction-test-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    Add-Type -AssemblyName System.IO.Compression
    $zipStream = New-Object System.IO.MemoryStream
    $zipStream.Write($crxBytes, $zipOffset, $crxBytes.Length - $zipOffset)
    $zipStream.Position = 0
    $archive = [IO.Compression.ZipArchive]::new($zipStream, [IO.Compression.ZipArchiveMode]::Read)
    if ($archive.Entries.Count -lt 2) { throw 'Browser package has no deployable content.' }
    foreach ($entry in $archive.Entries) {
        $destination = Join-Path $testRoot $entry.FullName
        New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destination, $true)
    }
    $archive.Dispose()
    $zipStream.Dispose()
    $manifestPath = Join-Path $testRoot 'manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.manifest_version -ne 3) { throw 'Extracted manifest is not Manifest V3.' }
    if ($manifest.version -notmatch '^\d+\.\d+\.\d+$') { throw 'Extracted browser package version is invalid.' }
    Write-Output "PowerShell 5.1 CRX extraction passed for $($manifest.version)."
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
