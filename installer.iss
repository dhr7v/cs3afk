; cs2afk3 installer (Inno Setup 6)
; Build: iscc installer.iss  (or use the CI/release pipeline)
#define AppName "cs2afk3"
#define AppVersion "1.0.0"

[Setup]
AppId={{8F2C3A4E-6B1D-4F7A-9C2E-3D5B7A9F1E20}}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
OutputBaseFilename=cs2afk3-setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
WizardStyle=modern

[Files]
Source: "target\release\cs2afk3.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\cs2afk3.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\cs2afk3.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Launch at startup (HKCU Run, no admin)"; GroupDescription: "Startup:"

[Run]
Filename: "{app}\cs2afk3.exe"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = tsPostInstall then
  begin
    if WizardWasTask('autostart') then
      Exec('reg.exe',
        'add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v cs2afk3 /t REG_SZ /d "''{app}\cs2afk3.exe''" /f',
        '', SW_HIDE, ewWaitUntilDone, nil);
  end;
end;