[CmdletBinding()]
param(
    [ValidateSet('Chrome', 'Edge', 'Both')][string]$Browser = 'Both',
    [string]$GoBinary = '',
    [string]$NodeExecutable = '',
    [string]$NpmExecutable = '',
    [ValidatePattern('^127\.0\.0\.1:[0-9]+$')]
    [string]$AgentListen = '127.0.0.1:8765',
    [switch]$SkipAgentBuild,
    [switch]$KeepDiagnostics
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the managed-install test from an elevated PowerShell session.'
}
if (-not $NodeExecutable) { $NodeExecutable = (Get-Command node -ErrorAction Stop).Source }
if (-not $NpmExecutable) { $NpmExecutable = (Get-Command npm -ErrorAction Stop).Source }
$env:PATH = (Split-Path -Parent $NodeExecutable) + ';' + $env:PATH
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$workspace = (Resolve-Path (Join-Path $repoRoot '..')).Path
$extensionRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$managementRoot = Join-Path $repoRoot 'management'
$buildRoot = Join-Path $extensionRoot '.build\managed-install'
$sourceDir = Join-Path $buildRoot 'source'
$agentBinary = Join-Path $buildRoot 'themis-agent.exe'
$managementPort = 18767
$managementBase = "http://127.0.0.1:$managementPort"
$managementToken = 'themis-isolated-managed-install-token'
$managementServer = $null
$fixtureServer = $null
$agentServer = $null
$browserProcesses = @()
$policyBackup = @{}
$nativeBackup = @{}

. (Join-Path $extensionRoot 'scripts\Install-ThemisManagedBrowser.ps1')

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

function Test-ThemisManagedPolicyEntry {
    param([string]$Value, $Policy)
    return $Value -like "$($Policy.ExtensionId);*" -or $Value -like "$($Policy.ExtensionId)@*"
}

try {
    Push-Location $extensionRoot
    try { & $NpmExecutable run build:fixture; if ($LASTEXITCODE -ne 0) { throw 'Fixture build failed.' } } finally { Pop-Location }
    New-Item -ItemType Directory -Path $buildRoot -Force | Out-Null
    if (Test-Path -LiteralPath $sourceDir) { Remove-Item -LiteralPath $sourceDir -Recurse -Force }
    New-Item -ItemType Directory -Path $sourceDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $extensionRoot 'manifest.fixture.json') -Destination (Join-Path $sourceDir 'manifest.json') -Force
    Copy-Item -Path (Join-Path $extensionRoot 'dist') -Destination (Join-Path $sourceDir 'dist') -Recurse -Force
    Copy-Item -Path (Join-Path $extensionRoot 'assets') -Destination (Join-Path $sourceDir 'assets') -Recurse -Force

    if (-not $SkipAgentBuild) {
        if (-not $GoBinary) {
            foreach ($candidate in @((Join-Path $workspace '.toolchain\go1.26.11\go\bin\go.exe'), (Join-Path $workspace '.tools\go\bin\go.exe'))) {
                if (Test-Path -LiteralPath $candidate -PathType Leaf) { $GoBinary = $candidate; break }
            }
        }
        if (-not $GoBinary) { throw 'Go compiler was not found.' }
        $env:GOTOOLCHAIN = 'local'
        $env:GOPATH = Join-Path $workspace '.toolchain\gopath'
        $env:GOCACHE = Join-Path $workspace '.toolchain\gocache'
        Push-Location (Join-Path $repoRoot 'agent')
        try { & $GoBinary build -o $agentBinary ./cmd/themis; if ($LASTEXITCODE -ne 0) { throw 'Agent build failed.' } } finally { Pop-Location }
    }

    $managementData = Join-Path $buildRoot 'management-data'
    New-Item -ItemType Directory -Path $managementData -Force | Out-Null
    $store = @{ version = 1; events = @(); endpoints = @(); policies = @(@{ id = 'secret-egress'; enabled = $true; action = 'block'; updated_at = [DateTime]::UtcNow.ToString('o') }) }
    [IO.File]::WriteAllText((Join-Path $managementData 'store.json'), ($store | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    $env:THEMIS_DATA_DIR = $managementData
    $env:THEMIS_MANAGEMENT_PORT = [string]$managementPort
    $env:THEMIS_MANAGEMENT_HOST = '127.0.0.1'
    $env:THEMIS_MANAGEMENT_TOKEN = $managementToken
    $env:THEMIS_BROWSER_SENSOR_SOURCE_DIR = $sourceDir
    $env:THEMIS_BROWSER_SENSOR_CODEBASE = "$managementBase/browser-sensor/themis-browser-sensor.crx"
    $managementServer = Start-Process -FilePath $NodeExecutable -ArgumentList (Join-Path $managementRoot 'server\index.mjs') -WindowStyle Hidden -RedirectStandardOutput (Join-Path $buildRoot 'management.stdout.log') -RedirectStandardError (Join-Path $buildRoot 'management.stderr.log') -PassThru
    Wait-HttpReady "$managementBase/api/health" | Out-Null
    $metadata = Invoke-RestMethod -Uri "$managementBase/api/browser-sensor/metadata" -Headers @{ Authorization = "Bearer $managementToken" }
    $policy = Resolve-ThemisBrowserPolicy -Metadata $metadata -ManagementBase $managementBase
    $trust = Get-ThemisBrowserManagementTrust
    if (-not $trust.IsTrusted) {
        throw 'Real managed CRX installation requires a trusted managed Windows device or a store-hosted extension. This unmanaged device cannot pass the Chrome self-hosted force-install gate.'
    }

    $tokenBytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($tokenBytes)
    $localToken = ($tokenBytes | ForEach-Object { $_.ToString('x2') }) -join ''
    $tokenFile = Join-Path $buildRoot 'local-token.txt'
    [IO.File]::WriteAllText($tokenFile, $localToken, [Text.UTF8Encoding]::new($false))
    $env:THEMIS_API_TOKEN = $localToken
    $agentServer = Start-Process -FilePath $agentBinary -ArgumentList @('serve', '--listen', $AgentListen, '--mode', 'balanced') -WindowStyle Hidden -PassThru
    Wait-HttpReady "http://$AgentListen/health" | Out-Null

    foreach ($path in @(
        'HKCU:\Software\Policies\Google\Chrome\ExtensionInstallForcelist',
        'HKCU:\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist'
    )) {
        $properties = @((Get-ItemProperty -Path $path -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })
        $policyBackup[$path] = @($properties | Where-Object { Test-ThemisManagedPolicyEntry -Value ([string]$_.Value) -Policy $policy })
    }
    foreach ($key in @('HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.prismaedge.themis', 'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.prismaedge.themis')) {
        $nativeBackup[$key] = (Get-ItemProperty -Path $key -ErrorAction SilentlyContinue).'(Default)'
    }
    & (Join-Path $extensionRoot 'scripts\Register-ThemisNativeHost.ps1') -ExtensionId $policy.ExtensionId -LocalApiTokenFile $tokenFile -AgentBinary $agentBinary -Listen $AgentListen -ConfigRoot (Join-Path $buildRoot 'config') -InstallRoot $buildRoot -ManagementBase $managementBase
    Set-ThemisManagedBrowserPolicy -Policy $policy

    $fixtureServer = Start-Process -FilePath $NodeExecutable -ArgumentList (Join-Path $extensionRoot 'fixtures\fixture-server.mjs') -WindowStyle Hidden -RedirectStandardOutput (Join-Path $buildRoot 'fixture.stdout.log') -RedirectStandardError (Join-Path $buildRoot 'fixture.stderr.log') -PassThru
    Wait-HttpReady 'http://127.0.0.1:8766/health' | Out-Null
    $targets = @()
    if ($Browser -in @('Chrome', 'Both')) { $targets += @{ Name = 'chrome'; Executable = 'C:\Program Files\Google\Chrome\Application\chrome.exe' } }
    if ($Browser -in @('Edge', 'Both')) { $targets += @{ Name = 'edge'; Executable = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' } }
    if (-not $env:COMSPEC) { $env:COMSPEC = Join-Path $env:SystemRoot 'System32\cmd.exe' }
    $results = @()
    foreach ($target in $targets) {
        if (-not (Test-Path -LiteralPath $target.Executable -PathType Leaf)) { throw "Browser executable not found: $($target.Executable)" }
        $index = [array]::IndexOf($targets, $target)
        $debugPort = 9440 + $index
        $profile = Join-Path $buildRoot "profiles\$($target.Name)"
        $browserArguments = @('--headless=new', '--disable-gpu', '--no-first-run', '--enable-logging=stderr', '--v=1', "--remote-debugging-port=$debugPort", "--user-data-dir=$profile", 'about:blank')
        $process = Start-Process -FilePath $target.Executable -ArgumentList $browserArguments `
            -RedirectStandardOutput (Join-Path $buildRoot "$($target.Name).stdout.log") `
            -RedirectStandardError (Join-Path $buildRoot "$($target.Name).stderr.log") -PassThru
        $browserProcesses += $process
        Wait-HttpReady "http://127.0.0.1:$debugPort/json/version" | Out-Null
        $deadline = [DateTime]::UtcNow.AddSeconds(90)
        $extensionReady = $false
        do {
            Start-Sleep -Seconds 1
            $browserTargets = Invoke-RestMethod -Uri "http://127.0.0.1:$debugPort/json/list" -TimeoutSec 3
            $extensionReady = @($browserTargets | Where-Object { $_.url -like "chrome-extension://$($policy.ExtensionId)/*" }).Count -gt 0
        } while (-not $extensionReady -and [DateTime]::UtcNow -lt $deadline)
        if (-not $extensionReady) { throw "Managed extension did not install for $($target.Name)." }

        Invoke-RestMethod -Uri 'http://127.0.0.1:8766/__reset' -Method Post | Out-Null
        $page = [uri]::EscapeDataString('http://127.0.0.1:8766/gemini.html?scenario=benign')
        Invoke-RestMethod -Method Put -Uri "http://127.0.0.1:$debugPort/json/new?$page" | Out-Null
        $deadline = [DateTime]::UtcNow.AddSeconds(45)
        $observations = @()
        do {
            Start-Sleep -Milliseconds 500
            $fixture = Invoke-RestMethod -Uri 'http://127.0.0.1:8766/__results' -TimeoutSec 3
            $observations = @($fixture.observations)
        } while ($observations.Count -lt 1 -and [DateTime]::UtcNow -lt $deadline)
        if ($observations.Count -lt 1 -or @($observations | Where-Object { $_.status -eq 'unavailable' }).Count) { throw "Managed native-host inspection failed for $($target.Name)." }
        $results += [PSCustomObject]@{ browser = $target.Name; extension_id = $policy.ExtensionId; version = $policy.Version; managed_install = $true; installation_mode = 'managed_forcelist'; unpacked_fallback = $false; native_observation = $true }
        Write-Output "$($target.Name): managed CRX installation and native observation passed."
    }
    $resultPath = Join-Path $buildRoot 'managed-install-results.json'
    $results | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $resultPath -Encoding UTF8
    Write-Output "Managed installation results: $resultPath"
} catch {
    New-Item -ItemType Directory -Path $buildRoot -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $buildRoot 'managed-install-error.txt'), $_.Exception.Message, [Text.UTF8Encoding]::new($false))
    throw
} finally {
    foreach ($process in $browserProcesses) { if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue } }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('chrome.exe', 'msedge.exe') -and $_.CommandLine -like "*$buildRoot\profiles*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    if ($agentServer -and -not $agentServer.HasExited) { Stop-Process -Id $agentServer.Id -Force -ErrorAction SilentlyContinue }
    if ($fixtureServer) { Stop-TestProcessTree $fixtureServer.Id }
    if ($managementServer) { Stop-TestProcessTree $managementServer.Id }
    $nativeBinary = Join-Path $buildRoot 'themis-native-host.exe'
    Get-CimInstance Win32_Process -Filter "Name='themis-native-host.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $nativeBinary } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    foreach ($path in $policyBackup.Keys) {
        $properties = @((Get-ItemProperty -Path $path -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })
        foreach ($entry in $properties | Where-Object { Test-ThemisManagedPolicyEntry -Value ([string]$_.Value) -Policy $policy }) {
            Remove-ItemProperty -Path $path -Name $entry.Name -ErrorAction SilentlyContinue
        }
        foreach ($entry in @($policyBackup[$path])) {
            Set-ItemProperty -Path $path -Name $entry.Name -Value $entry.Value
        }
    }
    foreach ($key in $nativeBackup.Keys) {
        if ($null -eq $nativeBackup[$key]) { Remove-Item -Path $key -Recurse -ErrorAction SilentlyContinue }
        else { if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }; Set-ItemProperty -Path $key -Name '(Default)' -Value $nativeBackup[$key] }
    }
    if (-not $KeepDiagnostics) { Remove-Item -LiteralPath (Join-Path $buildRoot 'profiles') -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item Env:THEMIS_API_TOKEN, Env:THEMIS_DATA_DIR, Env:THEMIS_MANAGEMENT_PORT, Env:THEMIS_MANAGEMENT_HOST, Env:THEMIS_MANAGEMENT_TOKEN, Env:THEMIS_BROWSER_SENSOR_SOURCE_DIR, Env:THEMIS_BROWSER_SENSOR_CODEBASE -ErrorAction SilentlyContinue
}
