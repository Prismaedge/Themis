$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $repoRoot 'scripts\agent-arguments.ps1')

$defaultArguments = @(New-ThemisAgentArguments -RulesDir 'C:\Themis\rules' -Mode 'audit')
if (@($defaultArguments | Where-Object { $_ -in @('--clipboard-sensor', '--usb-sensor') }).Count -ne 0) {
    throw 'Native sensors must remain disabled by default.'
}
if ($defaultArguments[0] -ne 'tray' -or $defaultArguments[3] -ne '--rules' -or $defaultArguments[6] -ne 'audit') {
    throw 'Default tray agent argument projection changed unexpectedly.'
}

$enabledArguments = @(New-ThemisAgentArguments -RulesDir 'C:\Themis\rules' -Mode 'balanced' -ClipboardSensor -USBSensor)
if (@($enabledArguments | Where-Object { $_ -eq '--clipboard-sensor' }).Count -ne 1) {
    throw 'Clipboard sensor flag missing or duplicated.'
}
if (@($enabledArguments | Where-Object { $_ -eq '--usb-sensor' }).Count -ne 1) {
    throw 'USB sensor flag missing or duplicated.'
}

$installer = Get-Content -LiteralPath (Join-Path $repoRoot 'installer\themis.iss') -Raw
foreach ($required in @('ThemisEnableClipboardSensor', 'ThemisEnableUSBSensor', 'ThemisPackageSuffix', '-ClipboardSensor', '-USBSensor')) {
    if (-not $installer.Contains($required)) { throw "Installer is missing rollout control: $required" }
}
Write-Output 'Native sensor installer rollout tests passed.'
