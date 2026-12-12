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
