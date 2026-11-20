param(
    [string]$ConfigPath = "$env:ProgramData\Atlas\agent.json"
)

$ErrorActionPreference = 'Stop'
$logDir = Join-Path $env:ProgramData 'Atlas\logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$transcriptStarted = $false
try {
    Start-Transcript -Path (Join-Path $logDir 'launcher.log') -Append | Out-Null
    $transcriptStarted = $true
} catch {
    Write-Warning "Unable to start launcher transcript: $($_.Exception.Message)"
}
Write-Output 'Atlas launcher starting the tray agent.'
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json

$tokenMap = @{
    api_token = 'ATLAS_API_TOKEN'
    presidio_token = 'ATLAS_PRESIDIO_TOKEN'
    guardrail_token = 'ATLAS_GUARDRAIL_TOKEN'
    firewall_token = 'ATLAS_FIREWALL_TOKEN'
    management_token = 'ATLAS_MANAGEMENT_TOKEN'
}
foreach ($entry in $tokenMap.GetEnumerator()) {
    $value = $config.($entry.Key)
    if ($null -ne $value -and "$value" -ne '') {
        [Environment]::SetEnvironmentVariable($entry.Value, "$value", 'Process')
    }
}

& $config.binary_path @($config.arguments)
$agentExitCode = $LASTEXITCODE
Write-Output "Atlas agent stopped with exit code $agentExitCode."
if ($transcriptStarted) { Stop-Transcript | Out-Null }
exit $agentExitCode
