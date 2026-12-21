#ifndef ThemisDefaultManagementUrl
#define ThemisDefaultManagementUrl "http://127.0.0.1:8787/api/events"
#endif
#ifndef ThemisDefaultPresidioUrl
#define ThemisDefaultPresidioUrl "http://10.128.1.93:5002"
#endif
#ifndef ThemisDefaultGuardrailUrl
#define ThemisDefaultGuardrailUrl "http://10.128.1.93:9081/evaluate"
#endif
#ifndef ThemisDefaultFirewallUrl
#define ThemisDefaultFirewallUrl "http://10.128.1.93:9090/api/events"
#endif
#ifndef ThemisDefaultGatewayProxy
#define ThemisDefaultGatewayProxy "http://10.128.1.93:8888"
#endif
#ifndef ThemisEnableClipboardSensor
#define ThemisEnableClipboardSensor "false"
#endif
#ifndef ThemisEnableUSBSensor
#define ThemisEnableUSBSensor "false"
#endif
#ifndef ThemisPackageSuffix
#define ThemisPackageSuffix ""
#endif
#ifndef ThemisAgentSignCheck
#define ThemisAgentSignCheck "signcheck"
#endif
#ifndef ThemisAppVersion
#define ThemisAppVersion "0.1.26"
#endif

[Setup]
AppId={{6F7B76D3-54AC-4EB6-AB06-77C0E7798E4D}
AppName=Themis Endpoint Agent
AppVersion={#ThemisAppVersion}
AppPublisher=Prismaedge
AppPublisherURL=https://github.com/Prismaedge/Themis
DefaultDirName={commonappdata}\Themis\Setup
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
OutputDir=output
OutputBaseFilename=Themis-Endpoint-Agent-{#ThemisAppVersion}-Windows-x64{#ThemisPackageSuffix}
SetupIconFile=..\agent\cmd\themis\assets\themis.ico
UninstallDisplayIcon={app}\agent\themis-agent.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "..\agent\themis-agent.exe"; DestDir: "{app}\agent"; Flags: ignoreversion {#ThemisAgentSignCheck}
Source: "..\scripts\install-windows.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\agent-arguments.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\start-agent.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\uninstall-windows.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\stop-agent.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\install-numbat.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\browser-extension\scripts\Install-ThemisManagedBrowser.ps1"; DestDir: "{app}\browser-extension\scripts"; Flags: ignoreversion
Source: "..\browser-extension\scripts\Remove-ThemisManagedBrowser.ps1"; DestDir: "{app}\browser-extension\scripts"; Flags: ignoreversion
Source: "..\browser-extension\scripts\Register-ThemisNativeHost.ps1"; DestDir: "{app}\browser-extension\scripts"; Flags: ignoreversion
Source: "..\browser-extension\scripts\Get-ThemisExtensionId.ps1"; DestDir: "{app}\browser-extension\scripts"; Flags: ignoreversion
Source: "..\browser-extension\unpacked\*"; DestDir: "{app}\browser-extension\unpacked"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\browser-extension\package\*"; DestDir: "{app}\browser-extension\package"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\third_party\numbat\*"; DestDir: "{app}\numbat"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\rules\published\*"; DestDir: "{app}\rules\published"; Flags: ignoreversion recursesubdirs createallsubdirs

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-windows.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveThemisAgentTask"

[UninstallDelete]
Type: files; Name: "{commonappdata}\Themis\agent.json"
Type: files; Name: "{commonappdata}\Themis\themis-agent.exe"
Type: files; Name: "{commonappdata}\Themis\start-agent.ps1"
Type: filesandordirs; Name: "{commonappdata}\Themis\rules"
Type: filesandordirs; Name: "{commonappdata}\Themis\browser-sensor"
Type: files; Name: "{commonappdata}\Themis\Browser-Sensor-Install.txt"
Type: dirifempty; Name: "{commonappdata}\Themis"

[Code]
var
  ManagementPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  ManagementPage := CreateInputQueryPage(wpSelectDir, 'Themis Management', 'Connect this endpoint to its management server.', 'Enter the events API URL and access token supplied by your administrator.');
  ManagementPage.Add('Management events URL:', False);
  ManagementPage.Add('Management access token:', True);
  ManagementPage.Values[0] := '{#ThemisDefaultManagementUrl}';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = ManagementPage.ID then
  begin
    if (Trim(ManagementPage.Values[0]) = '') or (Trim(ManagementPage.Values[1]) = '') then
    begin
      MsgBox('Both the Management URL and access token are required.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function StopExistingThemisAgent: String;
var
  ResultCode: Integer;
  StopScript: String;
begin
  Result := '';
  try
    ExtractTemporaryFile('stop-agent.ps1');
    StopScript := ExpandConstant('{tmp}\stop-agent.ps1');
    if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + StopScript + '"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      Result := 'Unable to stop the running Themis endpoint before replacement.';
  except
    Result := 'Themis endpoint stop failed: ' + GetExceptionMessage;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := StopExistingThemisAgent;
  if Result <> '' then
  begin
    exit;
  end;
  if SaveStringToFile(ExpandConstant('{tmp}\themis-management-token'), ManagementPage.Values[1], False) then
    Result := ''
  else
    Result := 'Unable to prepare secure endpoint configuration.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Output: TExecOutput;
  Params: String;
  ErrorText: String;
  I: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := 'Configuring and starting the Themis tray agent...';
    Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
      ExpandConstant('{app}\scripts\install-windows.ps1') + '" -BinaryPath "' +
      ExpandConstant('{app}\agent\themis-agent.exe') + '" -RulesDir "' +
      ExpandConstant('{app}\rules\published') + '" -BrowserSensorDir "' +
      ExpandConstant('{app}\browser-extension\unpacked') + '" -ManagementUrl "' +
      ManagementPage.Values[0] + '" -NumbatSourceDir "' + ExpandConstant('{app}\numbat') + '" -PresidioUrl "{#ThemisDefaultPresidioUrl}"' +
      ' -GuardrailUrl "{#ThemisDefaultGuardrailUrl}" -FirewallUrl "{#ThemisDefaultFirewallUrl}" -GatewayProxy "{#ThemisDefaultGatewayProxy}" -ManagementTokenFile "' +
      ExpandConstant('{tmp}\themis-management-token') + '" -Start';
    if '{#ThemisEnableClipboardSensor}' = 'true' then
      Params := Params + ' -ClipboardSensor';
    if '{#ThemisEnableUSBSensor}' = 'true' then
      Params := Params + ' -USBSensor';
    if not ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      Params, '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode, Output) or (ResultCode <> 0) then
    begin
      ErrorText := 'Themis agent configuration failed.';
      for I := 0 to GetArrayLength(Output.StdErr) - 1 do
        ErrorText := ErrorText + #13#10 + Output.StdErr[I];
      MsgBox(ErrorText, mbCriticalError, MB_OK);
      RaiseException('Themis agent configuration failed.');
    end;
  end;
  if CurStep = ssDone then
  begin
    DeleteFile(ExpandConstant('{tmp}\themis-management-token'));
    MsgBox('Themis Browser Sensor is ready for manual installation.' #13#10#13#10 +
      'In Chrome or Edge, open the extensions page, enable Developer mode, click Load unpacked, and select:' #13#10 +
      ExpandConstant('{commonappdata}\Themis\browser-sensor') + #13#10#13#10 +
      'Detailed instructions: ' + ExpandConstant('{commonappdata}\Themis\Browser-Sensor-Install.txt'), mbInformation, MB_OK);
  end;
end;
