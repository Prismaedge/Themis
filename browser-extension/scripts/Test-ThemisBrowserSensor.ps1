[CmdletBinding()]
param(
    [ValidateSet('Chrome', 'Edge', 'Both')]
    [string]$Browser = 'Both',
    [string]$GoBinary = '',
    [switch]$SkipAgentBuild,
    [int]$RemoteDebugPort = 0,
    [switch]$KeepDiagnostics
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path
$extensionRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$managementRoot = Join-Path $workspace 'Themis\management'
if (-not $GoBinary) {
    foreach ($candidate in @((Join-Path $workspace '.toolchain\go1.26.11\go\bin\go.exe'), (Join-Path $workspace '.tools\go\bin\go.exe'))) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $GoBinary = $candidate; break }
    }
}
$buildRoot = Join-Path $extensionRoot '.build\fixture'
$agentBinary = Join-Path $buildRoot 'themis-agent.exe'
$fixtureServer = $null
$managementServer = $null
$agentServer = $null
$browserProcesses = @()
$nativeHostName = 'com.prismaedge.themis'
$managementPort = 18766
$managementBase = "http://127.0.0.1:$managementPort"
$managementToken = 'themis-isolated-fixture-management-token'
$nativeBackup = @{}

function Wait-HttpReady([string]$Url, [int]$Attempts = 80) {
    for ($index = 0; $index -lt $Attempts; $index++) {
        try { return Invoke-RestMethod -Uri $Url -TimeoutSec 2 } catch { Start-Sleep -Milliseconds 250 }
    }
    throw "HTTP service did not become ready: $Url"
}

function Stop-TestProcessTree([int]$RootProcessId) {
    $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$RootProcessId" -ErrorAction SilentlyContinue)
    foreach ($child in $children) { Stop-TestProcessTree $child.ProcessId }
    Stop-Process -Id $RootProcessId -Force -ErrorAction SilentlyContinue
    Wait-Process -Id $RootProcessId -Timeout 10 -ErrorAction SilentlyContinue
}

function Stop-TestAgent {
    if ($script:agentServer -and -not $script:agentServer.HasExited) {
        Stop-Process -Id $script:agentServer.Id -Force -ErrorAction SilentlyContinue
        $script:agentServer.WaitForExit()
    }
    $script:agentServer = $null
}

function Start-TestAgent {
    $script:agentServer = Start-Process -FilePath $agentBinary -ArgumentList @(
        'serve', '--listen', '127.0.0.1:8765', '--mode', 'balanced',
        '--management-url', "$managementBase/api/events", '--update-public-key', (Join-Path $buildRoot 'management-data\agent-update-public.pem')
    ) -WindowStyle Hidden -PassThru
    Wait-HttpReady 'http://127.0.0.1:8765/health' | Out-Null
    Start-Sleep -Milliseconds 3500
}

function Set-TestPolicy([string]$Action, [string]$FailureMode) {
    Invoke-RestMethod -Method Patch -Uri "$managementBase/api/policies/secret-egress" -Headers @{ Authorization = "Bearer $managementToken" } -ContentType 'application/json' -Body (@{ enabled = $true; action = $Action } | ConvertTo-Json) | Out-Null
    Invoke-RestMethod -Method Patch -Uri "$managementBase/api/browser-sensor/settings" -Headers @{ Authorization = "Bearer $managementToken" } -ContentType 'application/json' -Body (@{ inspection_failure_mode = $FailureMode } | ConvertTo-Json) | Out-Null
    Stop-TestAgent
    Start-TestAgent
}

function Invoke-Scenario {
    param(
        $Target,
        [int]$DebugPort,
        [string]$ProviderPage,
        [string]$Scenario,
        [string]$Action,
        [string]$FailureMode,
        [switch]$ExpectReceipt,
        [switch]$ExpectBlock,
        [switch]$ExpectPending,
        [switch]$AllowUnavailable
    )
    Invoke-RestMethod -Uri 'http://127.0.0.1:8766/__reset' -Method Post -TimeoutSec 2 | Out-Null
    $pageUrl = [uri]::EscapeDataString("http://127.0.0.1:8766/$ProviderPage.html?scenario=$Scenario")
    $created = Invoke-RestMethod -Method Put -Uri "http://127.0.0.1:$DebugPort/json/new?$pageUrl"
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(75)
        $result = $null
        do {
            Start-Sleep -Milliseconds 500
            $result = Invoke-RestMethod -Uri 'http://127.0.0.1:8766/__results' -TimeoutSec 3
            $observations = @($result.observations)
            $receipts = @($result.receipts)
            $ready = $observations.Count -gt 0
            if ($ExpectReceipt -and $receipts.Count -lt 1) { $ready = $false }
            if ($ExpectBlock -and @($observations | Where-Object { $_.status -eq 'blocked' }).Count -lt 1) { $ready = $false }
            if ($ExpectPending -and @($observations | Where-Object { $_.reason_code -eq 'inspection_pending' }).Count -lt 1) { $ready = $false }
        } while (-not $ready -and [DateTime]::UtcNow -lt $deadline)
        if (-not $ready) {
            $diagnostic = (& node (Join-Path $extensionRoot 'scripts\inspect-fixture.mjs') $DebugPort $created.id) -join "`n"
            throw "Scenario $Scenario timed out for $($Target.Name): $($result | ConvertTo-Json -Depth 6 -Compress). Browser: $diagnostic"
        }
        if (-not $AllowUnavailable -and @($observations | Where-Object { $_.status -eq 'unavailable' }).Count) { throw "Scenario $Scenario had unavailable inspection for $($Target.Name)." }
        if ($ExpectBlock) {
            if ($receipts.Count -ne 0) { throw "Blocked scenario $Scenario reached the provider for $($Target.Name)." }
        } elseif (@($observations | Where-Object { $_.status -eq 'blocked' -or $_.decision_action -eq 'block' }).Count) {
            throw "Non-blocking scenario $Scenario received a block verdict for $($Target.Name)."
        }
        if ($ExpectReceipt -and $receipts.Count -ne 1) { throw "Scenario $Scenario replayed $($receipts.Count) times for $($Target.Name)." }
        return [PSCustomObject]@{
            browser = $Target.Name; provider = $ProviderPage; scenario = $Scenario; policy = $Action; failure_mode = $FailureMode
            observations = $observations; receipts = $receipts
        }
    } finally {
        if ($created.id) { Invoke-RestMethod -Uri "http://127.0.0.1:$DebugPort/json/close/$($created.id)" -TimeoutSec 2 | Out-Null }
    }
}

try {
    Push-Location $extensionRoot
    try {
        & npm run build:fixture
        if ($LASTEXITCODE -ne 0) { throw 'Fixture extension build failed.' }
    } finally { Pop-Location }

    New-Item -ItemType Directory -Path $buildRoot -Force | Out-Null
    if (-not $SkipAgentBuild) {
        if (-not $GoBinary) { throw 'Go compiler was not found.' }
        $env:GOTOOLCHAIN = 'local'
        $env:GOPATH = Join-Path $workspace '.toolchain\gopath'
        $env:GOCACHE = Join-Path $workspace '.toolchain\gocache'
        Push-Location (Join-Path $workspace 'Themis\agent')
        try {
            & $GoBinary build -o $agentBinary ./cmd/themis
            if ($LASTEXITCODE -ne 0) { throw 'Themis endpoint build failed.' }
        } finally { Pop-Location }
    }
    if (-not (Test-Path -LiteralPath $agentBinary -PathType Leaf)) { throw "Themis agent binary not found: $agentBinary" }

    & node (Join-Path $extensionRoot 'scripts\prepare-fixture.mjs') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Fixture package preparation failed.' }
    $extensionId = (Get-Content -LiteralPath (Join-Path $buildRoot 'extension-id.txt') -Raw).Trim()
    $extensionOutput = Join-Path $buildRoot 'extension'
    $tokenFile = Join-Path $buildRoot 'local-token.txt'
    $env:THEMIS_API_TOKEN = (Get-Content -LiteralPath $tokenFile -Raw).Trim()

    $managementData = Join-Path $buildRoot 'management-data'
    New-Item -ItemType Directory -Path $managementData -Force | Out-Null
    $store = @{ version = 1; events = @(); endpoints = @(); policies = @(@{ id = 'secret-egress'; enabled = $true; action = 'block'; updated_at = [DateTime]::UtcNow.ToString('o') }) }
    [IO.File]::WriteAllText((Join-Path $managementData 'store.json'), ($store | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    $env:THEMIS_DATA_DIR = $managementData
    $env:THEMIS_MANAGEMENT_PORT = [string]$managementPort
    $env:THEMIS_MANAGEMENT_HOST = '127.0.0.1'
    $env:THEMIS_MANAGEMENT_TOKEN = $managementToken
    $managementServer = Start-Process -FilePath 'node' -ArgumentList (Join-Path $managementRoot 'server\index.mjs') -WindowStyle Hidden -PassThru
    Wait-HttpReady "$managementBase/api/health" | Out-Null

    $fixtureServer = Start-Process -FilePath 'node' -ArgumentList (Join-Path $extensionRoot 'fixtures\fixture-server.mjs') -WindowStyle Hidden -PassThru
    Wait-HttpReady 'http://127.0.0.1:8766/health' | Out-Null
    Start-TestAgent

    foreach ($key in @("HKCU:\Software\Google\Chrome\NativeMessagingHosts\$nativeHostName", "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$nativeHostName")) {
        $nativeBackup[$key] = (Get-ItemProperty -Path $key -ErrorAction SilentlyContinue).'(Default)'
    }
    & (Join-Path $extensionRoot 'scripts\Register-ThemisNativeHost.ps1') -ExtensionId $extensionId -LocalApiTokenFile $tokenFile -AgentBinary $agentBinary -ConfigRoot (Join-Path $buildRoot 'config') -InstallRoot $buildRoot

    $targets = @()
    if ($Browser -in @('Chrome', 'Both')) { $targets += @{ Name = 'chrome'; Executable = 'C:\Program Files\Google\Chrome\Application\chrome.exe' } }
    if ($Browser -in @('Edge', 'Both')) { $targets += @{ Name = 'edge'; Executable = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' } }
    if (-not $env:COMSPEC) { $env:COMSPEC = Join-Path $env:SystemRoot 'System32\cmd.exe' }

    foreach ($target in $targets) {
        if (-not (Test-Path -LiteralPath $target.Executable -PathType Leaf)) { throw "Browser executable not found: $($target.Executable)" }
        $profile = Join-Path $buildRoot "profiles\$($target.Name)"
        $targetIndex = [array]::IndexOf($targets, $target)
        $debugPort = if ($RemoteDebugPort -gt 0) { $RemoteDebugPort + $targetIndex } else { 9330 + $targetIndex }
        $process = Start-Process -FilePath $target.Executable -ArgumentList @(
            '--headless=new', '--disable-gpu', '--no-first-run', "--remote-debugging-port=$debugPort",
            "--user-data-dir=$profile", 'about:blank'
        ) -PassThru
        $browserProcesses += $process
        Wait-HttpReady "http://127.0.0.1:$debugPort/json/version" | Out-Null
        $loaded = (& node (Join-Path $extensionRoot 'scripts\load-extension.mjs') $debugPort $extensionOutput | ConvertFrom-Json)
        if ($loaded.id -ne $extensionId) { throw "Loaded extension ID mismatch: $($loaded.id)" }

        $results = @()
        Set-TestPolicy 'block' 'fail_closed'
        $results += Invoke-Scenario $target $debugPort 'gemini' 'benign' 'block' 'fail_closed' -ExpectReceipt
        $results += Invoke-Scenario $target $debugPort 'gemini' 'sensitive' 'block' 'fail_closed' -ExpectBlock
        $results += Invoke-Scenario $target $debugPort 'copilot' 'sensitive-input' 'block' 'fail_closed' -ExpectBlock
        $results += Invoke-Scenario $target $debugPort 'copilot' 'text-pdf' 'block' 'fail_closed' -ExpectReceipt
        $results += Invoke-Scenario $target $debugPort 'gemini' 'image-only' 'block' 'fail_closed' -ExpectBlock
        $results += Invoke-Scenario $target $debugPort 'copilot' 'pending' 'block' 'fail_closed' -ExpectReceipt -ExpectPending
        Set-TestPolicy 'block' 'fail_open'
        $results += Invoke-Scenario $target $debugPort 'gemini' 'image-only' 'block' 'fail_open' -ExpectReceipt
        Stop-TestAgent
        $results += Invoke-Scenario $target $debugPort 'gemini' 'benign' 'block' 'fail_open' -ExpectReceipt -AllowUnavailable
        Set-TestPolicy 'block' 'fail_closed'
        $results += Invoke-Scenario $target $debugPort 'gemini' 'benign' 'block' 'fail_closed' -ExpectReceipt
        Stop-TestAgent
        $results += Invoke-Scenario $target $debugPort 'gemini' 'image-only' 'block' 'fail_closed' -ExpectBlock -AllowUnavailable
        Set-TestPolicy 'observe' 'fail_closed'
        $results += Invoke-Scenario $target $debugPort 'copilot' 'sensitive' 'observe' 'fail_closed' -ExpectReceipt

        $resultPath = Join-Path $buildRoot "enforcement-results-$($target.Name).json"
        $results | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $resultPath -Encoding UTF8
        Write-Output "$($target.Name): $($results.Count) enforcement scenarios passed. Results: $resultPath"
    }
} finally {
    Stop-TestAgent
    foreach ($process in $browserProcesses) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -in @('chrome.exe', 'msedge.exe') -and $_.CommandLine -like "*$buildRoot\profiles*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    $nativeBinary = Join-Path $buildRoot 'themis-native-host.exe'
    Get-CimInstance Win32_Process -Filter "Name='themis-native-host.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -eq $nativeBinary } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    if ($managementServer) { Stop-TestProcessTree $managementServer.Id }
    if ($fixtureServer) { Stop-TestProcessTree $fixtureServer.Id }
    foreach ($key in $nativeBackup.Keys) {
        if ($null -eq $nativeBackup[$key]) { Remove-Item -Path $key -Recurse -ErrorAction SilentlyContinue }
        else { New-Item -Path $key -Force | Out-Null; Set-ItemProperty -Path $key -Name '(Default)' -Value $nativeBackup[$key] }
    }
    if (-not $KeepDiagnostics) {
        Remove-Item -LiteralPath (Join-Path $buildRoot 'config') -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $buildRoot 'profiles') -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item Env:THEMIS_API_TOKEN, Env:THEMIS_DATA_DIR, Env:THEMIS_MANAGEMENT_PORT, Env:THEMIS_MANAGEMENT_HOST, Env:THEMIS_MANAGEMENT_TOKEN -ErrorAction SilentlyContinue
}
