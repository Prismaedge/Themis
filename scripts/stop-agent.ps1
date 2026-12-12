[CmdletBinding()]
param(
    [string]$TaskName = 'Themis Agent',
    [string]$ConfigPath = (Join-Path $env:ProgramData 'Themis\agent.json'),
    [string]$InstallRoot = (Join-Path $env:ProgramData 'Themis')
)

$ErrorActionPreference = 'Stop'
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue

$expected = @()
function Add-ExpectedThemisPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        if (Test-Path -LiteralPath $full) { $full = (Resolve-Path -LiteralPath $full).Path }
        $script:expected += $full
    } catch {
        Write-Warning 'An Themis executable path could not be resolved and was not used for process selection.'
    }
}

Add-ExpectedThemisPath (Join-Path $InstallRoot 'themis-agent.exe')
if (Test-Path -LiteralPath $ConfigPath) {
    $configured = (Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json).binary_path
    Add-ExpectedThemisPath ([string]$configured)
}
$expected = $expected | Select-Object -Unique
$stopped = 0
Get-CimInstance Win32_Process -Filter "Name='themis-agent.exe'" | ForEach-Object {
    $candidate = $_.ExecutablePath
    if (-not $candidate) { return }
    try { $candidate = [IO.Path]::GetFullPath($candidate) } catch { return }
    $matched = $false
    foreach ($path in $expected) {
        if ([StringComparer]::OrdinalIgnoreCase.Equals($candidate, $path)) { $matched = $true; break }
    }
    if (-not $matched) { return }
    Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop
    Wait-Process -Id $_.ProcessId -Timeout 10 -ErrorAction SilentlyContinue
    $stopped++
}
Write-Output "Themis scheduled task stopped; exact-path agent processes stopped: $stopped."
