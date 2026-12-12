$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $repoRoot 'browser-extension\scripts\Register-ThemisNativeHost.ps1') -ExtensionId 'oigbpcjejefmijmpmomgfdhncgecaoop' -LocalApiTokenFile 'unused-when-dot-sourced'

$agentBinary = Join-Path $repoRoot 'agent\themis-agent.exe'
if (-not (Test-Path -LiteralPath $agentBinary -PathType Leaf)) { throw "Build the Themis agent before running this test: $agentBinary" }
$testRoot = Join-Path $repoRoot 'browser-extension\.build\native-host-replacement-test'
$lockedRoot = Join-Path $testRoot 'locked'
$otherRoot = Join-Path $testRoot 'other'
$sourceRoot = Join-Path $testRoot 'source'
$lockedBinary = Join-Path $lockedRoot 'themis-native-host.exe'
$otherBinary = Join-Path $otherRoot 'themis-native-host.exe'
$sourceBinary = Join-Path $sourceRoot 'themis-agent.exe'
$lockedProcess = $null
$otherProcess = $null
try {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
    New-Item -ItemType Directory -Path $lockedRoot, $otherRoot, $sourceRoot -Force | Out-Null
    Copy-Item -LiteralPath $agentBinary -Destination $lockedBinary
    Copy-Item -LiteralPath $agentBinary -Destination $otherBinary
    Copy-Item -LiteralPath $agentBinary -Destination $sourceBinary

    $lockedProcess = Start-Process -FilePath $lockedBinary -ArgumentList @('serve', '--listen', '127.0.0.1:0', '--mode', 'audit') -WindowStyle Hidden -PassThru
    $otherProcess = Start-Process -FilePath $otherBinary -ArgumentList @('serve', '--listen', '127.0.0.1:0', '--mode', 'audit') -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
    if ($lockedProcess.HasExited -or $otherProcess.HasExited) { throw 'Native-host lock fixtures did not stay running.' }

    Copy-ThemisNativeHostBinary -AgentBinary $sourceBinary -NativeBinary $lockedBinary
    Start-Sleep -Milliseconds 500
    if (-not $lockedProcess.HasExited) { throw 'The locked Themis native host was not stopped.' }
    if ($otherProcess.HasExited) { throw 'A native host at an unrelated path was stopped.' }
    $expectedHash = (Get-FileHash -LiteralPath $sourceBinary -Algorithm SHA256).Hash
    $actualHash = (Get-FileHash -LiteralPath $lockedBinary -Algorithm SHA256).Hash
    if ($actualHash -ne $expectedHash) { throw 'The replacement native-host binary does not match the agent binary.' }
    Write-Output 'Locked native-host replacement and exact-path process isolation tests passed.'
} finally {
    foreach ($process in @($lockedProcess, $otherProcess)) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
