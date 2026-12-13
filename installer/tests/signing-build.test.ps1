$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$build = Get-Content -LiteralPath (Join-Path $repo 'scripts\build-windows-installer.ps1') -Raw
$inno = Get-Content -LiteralPath (Join-Path $repo 'installer\themis.iss') -Raw

if ($inno -notmatch '#define ThemisAgentSignCheck "signcheck"') {
    throw 'Signed builds must retain source signature verification by default.'
}
if ($inno -notmatch 'Flags: ignoreversion \{#ThemisAgentSignCheck\}') {
    throw 'The agent source signature check is not projected into the installer.'
}
if (-not $build.Contains("`$agentSignCheck = if (`$SkipSigning) { '' } else { 'signcheck' }")) {
    throw 'Only an explicit SkipSigning build may disable the source signature check.'
}
if (-not $build.Contains('"/DThemisAgentSignCheck=$agentSignCheck"')) {
    throw 'The build script does not pass its signing mode to Inno Setup.'
}
if (-not $build.Contains("-ldflags '-s -w'")) {
    throw 'Installer agent builds must match the stripped signed-update binary.'
}

Write-Output 'Installer signing-mode and update-binary parity checks passed.'
