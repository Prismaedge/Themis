$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$stop = Join-Path $repo 'scripts\stop-agent.ps1'
if (-not (Test-Path $stop)) { throw 'stop-agent.ps1 is missing' }

$install = Get-Content (Join-Path $repo 'scripts\install-windows.ps1') -Raw
$stopIndex = $install.IndexOf('stop-agent.ps1')
$copyIndex = $install.IndexOf('Copy-Item -LiteralPath $BinaryPath')
if ($stopIndex -lt 0 -or $copyIndex -lt 0 -or $stopIndex -gt $copyIndex) { throw 'Direct installer copies before stopping Themis' }

$inno = Get-Content (Join-Path $repo 'installer\themis.iss') -Raw
if ($inno -notmatch 'PrepareToInstall' -or $inno -notmatch 'stop-agent\.ps1') { throw 'Inno Setup does not stop Themis before file replacement' }

$updater = Get-Content (Join-Path $repo 'agent\cmd\themis\update.go') -Raw
if ($updater -notmatch 'stop-agent\.ps1') { throw 'Automatic updater does not stop Themis before replacement' }

foreach ($path in @($stop, (Join-Path $repo 'scripts\install-windows.ps1'), (Join-Path $repo 'scripts\install-numbat.ps1'), (Join-Path $repo 'scripts\uninstall-windows.ps1'), (Join-Path $repo 'scripts\start-agent.ps1'))) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "PowerShell syntax error in $path" }
}
Write-Output 'Stop-before-copy and PowerShell syntax checks passed.'
