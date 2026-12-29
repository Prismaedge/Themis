function Assert-ThemisManagementURL {
    [CmdletBinding()]
    param([string]$Url)

    if ([string]::IsNullOrWhiteSpace($Url)) { return }
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin @('http', 'https') -or -not $uri.Host -or $uri.UserInfo) {
        throw 'Management URL must be an absolute HTTP(S) URL without credentials.'
    }
    if ($uri.Scheme -ne 'https' -and -not $uri.IsLoopback) {
        throw 'Management URL must use HTTPS for non-loopback endpoint communication.'
    }
}

function New-ThemisAgentArguments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RulesDir,
        [ValidateSet('balanced', 'strict', 'audit')][string]$Mode = 'audit',
        [switch]$ClipboardSensor,
        [switch]$USBSensor
    )
    $arguments = @('tray', '--listen', '127.0.0.1:8765', '--rules', $RulesDir, '--mode', $Mode)
    if ($ClipboardSensor) { $arguments += '--clipboard-sensor' }
    if ($USBSensor) { $arguments += '--usb-sensor' }
    return $arguments
}
