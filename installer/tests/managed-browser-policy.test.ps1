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
        Set-ItemProperty -Path $path -Name 'UnrelatedExtension' -Value 'unrelated@https://example.com/update.xml'
        if ((Get-ItemProperty -Path $path).UnrelatedExtension -ne 'unrelated@https://example.com/update.xml') { throw 'Disposable registry setup failed.' }
    }
    Set-ThemisManagedBrowserPolicy -Policy $result -RegistryRoot $testRoot
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $testRoot "$browser\ExtensionInstallForcelist"
        if ((Get-ItemPropertyValue -Path $path -Name 'ThemisBrowserSensor') -ne $expected) { throw 'Themis managed policy was not installed.' }
        if ((Get-ItemProperty -Path $path).UnrelatedExtension -ne 'unrelated@https://example.com/update.xml') { throw 'Themis installation changed unrelated policy.' }
    }
    Remove-ThemisManagedBrowserPolicy -ExtensionId $extensionId -RegistryRoot $testRoot
    foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
        $path = Join-Path $testRoot "$browser\ExtensionInstallForcelist"
        $values = Get-ItemProperty -Path $path
        if ($null -ne $values.ThemisBrowserSensor) { throw 'Matching Themis policy was not removed.' }
        if ($values.UnrelatedExtension -ne 'unrelated@https://example.com/update.xml') { throw "Unrelated browser policy was changed at $path. Actual: '$($values.UnrelatedExtension)'" }
    }
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
$managedRunnerPath = Join-Path $repoRoot 'browser-extension\scripts\Test-ThemisManagedInstall.ps1'
$managedRunner = Get-Content -LiteralPath $managedRunnerPath -Raw
foreach ($required in @(
    "Join-Path `$repoRoot 'management'",
    "Join-Path `$repoRoot 'agent'",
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
