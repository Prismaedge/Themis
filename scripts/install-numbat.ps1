[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$NumbatBinary,
    [Parameter(Mandatory = $true)][string]$SpoolPath,
    [ValidateSet('Install', 'Uninstall')][string]$Action = 'Install'
)

$ErrorActionPreference = 'Stop'
$targets = @('gemini', 'copilot', 'kimi')
$NumbatBinary = (Resolve-Path -LiteralPath $NumbatBinary).Path

if ($Action -eq 'Uninstall') {
    foreach ($target in $targets) {
        & $NumbatBinary hook uninstall --agent $target
        if ($LASTEXITCODE -ne 0) { Write-Warning "Numbat $target hook was not removed cleanly." }
    }
    return
}

$spoolDir = Split-Path -Parent $SpoolPath
New-Item -ItemType Directory -Path $spoolDir -Force | Out-Null
if (-not (Test-Path -LiteralPath $SpoolPath)) {
    New-Item -ItemType File -Path $SpoolPath -Force | Out-Null
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $spoolDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "$($identity):(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to protect the Numbat local spool.' }

foreach ($target in $targets) {
    & $NumbatBinary hook install --agent $target --emit all --content raw --output file --output-file $SpoolPath
    if ($LASTEXITCODE -ne 0) { throw "Numbat $target monitor-only hook installation failed." }
}
Write-Output 'Numbat monitor-only hooks installed for Gemini CLI, Copilot CLI/VS Code, and Kimi Code.'
