param(
    [string]$ConfigPath = "$env:ProgramData\Atlas\agent.json"
)

$ErrorActionPreference = 'Stop'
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
exit $LASTEXITCODE
