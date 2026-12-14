$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $repoRoot 'browser-extension\scripts\Install-ThemisManagedBrowser.ps1')
. (Join-Path $repoRoot 'browser-extension\scripts\Remove-ThemisManagedBrowser.ps1')

$extensionId = 'oigbpcjejefmijmpmomgfdhncgecaoop'
$metadata = @{ id = $extensionId; version = '0.1.0'; sha256 = ('a' * 64) }
$result = Resolve-ThemisBrowserPolicy -Metadata $metadata -ManagementBase 'http://10.128.1.93:8080/api/events'
$expected = "$extensionId;http://10.128.1.93:8080/browser-sensor/manifest.xml"
if ($result.ChromePolicyValue -ne $expected) { throw "Unexpected Chrome policy: $($result.ChromePolicyValue)" }
if ($result.EdgePolicyValue -ne $expected) { throw "Unexpected Edge policy: $($result.EdgePolicyValue)" }

$testRoot = "HKCU:\Software\Themis\Tests\$(New-Guid)"
try {
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $testRoot "$browser\ExtensionInstallForcelist"
        New-Item -Path $path -Force | Out-Null
        Set-ItemProperty -Path $path -Name '1' -Value 'unrelated@https://example.com/update.xml'
        Set-ItemProperty -Path $path -Name '2' -Value "$extensionId;http://old.invalid/manifest.xml"
        Set-ItemProperty -Path $path -Name '3' -Value "$extensionId@https://old.invalid/manifest.xml"
        Set-ItemProperty -Path $path -Name 'ThemisBrowserSensor' -Value "$extensionId;http://duplicate.invalid/manifest.xml"
        if ((Get-ItemProperty -Path $path).'1' -ne 'unrelated@https://example.com/update.xml') { throw 'Disposable registry setup failed.' }
    }
    Set-ThemisManagedBrowserPolicy -Policy $result -RegistryRoot $testRoot
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $testRoot "$browser\ExtensionInstallForcelist"
        $values = Get-ItemProperty -Path $path
        $themis = @($values.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -like "$extensionId;*" })
        if ($themis.Count -ne 1) { throw 'Themis policy must contain exactly one extension entry.' }
        if ($themis[0].Name -notmatch '^\d+$' -or $themis[0].Value -ne $expected) { throw 'Themis managed policy is not a numbered deduplicated entry.' }
        if ($values.'1' -ne 'unrelated@https://example.com/update.xml') { throw 'Themis installation changed unrelated policy.' }
    }
    Remove-ThemisManagedBrowserPolicy -ExtensionId $extensionId -RegistryRoot $testRoot
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $testRoot "$browser\ExtensionInstallForcelist"
        $values = Get-ItemProperty -Path $path
        if (@($values.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -like "$extensionId;*" }).Count) { throw 'Matching Themis policy was not removed.' }
        if ($values.'1' -ne 'unrelated@https://example.com/update.xml') { throw "Unrelated browser policy was changed at $path." }
    }
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $allowPath = Join-Path $testRoot "$browser\ExtensionInstallAllowlist"
        $sourcePath = Join-Path $testRoot "$browser\ExtensionInstallSources"
        New-Item -Path $allowPath, $sourcePath -Force | Out-Null
        Set-ItemProperty -Path $allowPath -Name '1' -Value $extensionId
        Set-ItemProperty -Path $allowPath -Name '2' -Value 'unrelatedextensionid'
        Set-ItemProperty -Path $sourcePath -Name '1' -Value 'http://10.128.1.93:8080/*'
        Set-ItemProperty -Path $sourcePath -Name '2' -Value 'https://unrelated.example/*'
    }
    Remove-ThemisManagedBrowserPolicy -ExtensionId $extensionId -RegistryRoot $testRoot -ManagementBase 'http://10.128.1.93:8080'
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $allowPath = Join-Path $testRoot "$browser\ExtensionInstallAllowlist"
        $sourcePath = Join-Path $testRoot "$browser\ExtensionInstallSources"
        $allowValues = (Get-ItemProperty -Path $allowPath).PSObject.Properties
        $sourceValues = (Get-ItemProperty -Path $sourcePath).PSObject.Properties
        if (@($allowValues | Where-Object { $_.Value -eq $extensionId }).Count) { throw 'Stale Themis allowlist cleanup failed.' }
        if (@($sourceValues | Where-Object { $_.Value -eq 'http://10.128.1.93:8080/*' }).Count) { throw 'Stale Themis source cleanup failed.' }
        if (@($allowValues | Where-Object { $_.Value -eq 'unrelatedextensionid' }).Count -ne 1) { throw 'Unrelated allowlist policy was changed.' }
        if (@($sourceValues | Where-Object { $_.Value -eq 'https://unrelated.example/*' }).Count -ne 1) { throw 'Unrelated install-source policy was changed.' }
    }
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
$installerScript = Get-Content -LiteralPath (Join-Path $repoRoot 'browser-extension\scripts\Install-ThemisManagedBrowser.ps1') -Raw
foreach ($forbidden in @('--load-extension', 'browser-sensor-unpacked', 'RunOnce')) {
    if ($installerScript.Contains($forbidden)) { throw "Unpacked browser fallback is still present: $forbidden" }
}
$managedRunnerPath = Join-Path $repoRoot 'browser-extension\scripts\Test-ThemisManagedInstall.ps1'
$managedRunner = Get-Content -LiteralPath $managedRunnerPath -Raw
foreach ($required in @(
    "Join-Path `$repoRoot 'management'",
    "Join-Path `$repoRoot 'agent'",
    '[string]$AgentListen = ''127.0.0.1:8765''',
    '-Listen $AgentListen',
    "Copy-Item -Path (Join-Path `$extensionRoot 'assets') -Destination (Join-Path `$sourceDir 'assets') -Recurse -Force",
    'function Stop-TestProcessTree',
    'if ($managementServer) { Stop-TestProcessTree $managementServer.Id }',
    'if ($fixtureServer) { Stop-TestProcessTree $fixtureServer.Id }'
)) {
    if (-not $managedRunner.Contains($required)) { throw "Managed-install runner is missing hardening: $required" }
}
$fixtureManifest = Get-Content -LiteralPath (Join-Path $repoRoot 'browser-extension\manifest.fixture.json') -Raw | ConvertFrom-Json
foreach ($icon in $fixtureManifest.icons.PSObject.Properties) {
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot "browser-extension\$($icon.Value)") -PathType Leaf)) {
        throw "Managed fixture icon is unavailable: $($icon.Value)"
    }
}
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($managedRunnerPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Managed-install runner has a PowerShell syntax error.' }

Write-Output 'Managed browser policy, selective cleanup, and managed-runner checks passed.'
