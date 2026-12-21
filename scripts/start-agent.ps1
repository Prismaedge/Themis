param(
    [string]$ConfigPath = "$env:ProgramData\Themis\agent.json"
)

$ErrorActionPreference = 'Stop'
$logDir = Join-Path $env:ProgramData 'Themis\logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$transcriptStarted = $false
try {
    Start-Transcript -Path (Join-Path $logDir 'launcher.log') -Append | Out-Null
    $transcriptStarted = $true
} catch {
    Write-Warning "Unable to start launcher transcript: $($_.Exception.Message)"
}
Write-Output 'Themis launcher starting the tray agent.'
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json

$tokenMap = @{
    api_token = 'THEMIS_API_TOKEN'
    presidio_token = 'THEMIS_PRESIDIO_TOKEN'
    guardrail_token = 'THEMIS_GUARDRAIL_TOKEN'
    firewall_token = 'THEMIS_FIREWALL_TOKEN'
    management_token = 'THEMIS_MANAGEMENT_TOKEN'
    url_verdict_token = 'THEMIS_URL_VERDICT_TOKEN'
}
foreach ($entry in $tokenMap.GetEnumerator()) {
    $value = $config.($entry.Key)
    if ($null -ne $value -and "$value" -ne '') {
        [Environment]::SetEnvironmentVariable($entry.Value, "$value", 'Process')
    }
}
if ($config.numbat_spool) { [Environment]::SetEnvironmentVariable('THEMIS_NUMBAT_SPOOL', [string]$config.numbat_spool, 'Process') }
if ($config.numbat_version) { [Environment]::SetEnvironmentVariable('THEMIS_NUMBAT_VERSION', [string]$config.numbat_version, 'Process') }
$environmentMap = @{
    management_ca_file = 'THEMIS_MANAGEMENT_CA_FILE'
    management_cert_file = 'THEMIS_MANAGEMENT_CERT_FILE'
    management_key_file = 'THEMIS_MANAGEMENT_KEY_FILE'
    management_tls_server_name = 'THEMIS_MANAGEMENT_TLS_SERVER_NAME'
    management_require_https = 'THEMIS_MANAGEMENT_REQUIRE_HTTPS'
    url_verdict_url = 'THEMIS_URL_VERDICT_URL'
    url_verdict_scope = 'THEMIS_URL_VERDICT_SCOPE'
    url_verdict_cache_file = 'THEMIS_URL_VERDICT_CACHE_FILE'
}
foreach ($entry in $environmentMap.GetEnumerator()) {
    $value = $config.($entry.Key)
    if ($null -ne $value -and "$value" -ne '') {
        [Environment]::SetEnvironmentVariable($entry.Value, "$value", 'Process')
    }
}

& $config.binary_path @($config.arguments)
$agentExitCode = $LASTEXITCODE
Write-Output "Themis agent stopped with exit code $agentExitCode."
if ($transcriptStarted) { Stop-Transcript | Out-Null }
exit $agentExitCode
