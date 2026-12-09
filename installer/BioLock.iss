; BioLock Windows v1 Per-User Installer (Inno Setup 6)
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#ifndef StagedAppDir
  #define StagedAppDir "..\artifacts\release\BioLock-1.0.0-win-x64\app"
#endif
#ifndef OutputDir
  #define OutputDir "..\artifacts\release"
#endif

[Setup]
AppId={{8D6B4F9A-7B12-4F55-9D1C-5E48D3D8D101}
AppName=BioLock
AppVersion={#MyAppVersion}
AppPublisher=BioLock Contributors
DefaultDirName={localappdata}\Programs\BioLock
DefaultGroupName=BioLock
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir={#OutputDir}
OutputBaseFilename=BioLock-Setup-{#MyAppVersion}-win-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\BioLock.Desktop.exe
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
LicenseFile=..\LICENSE

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "startupagent"; Description: "Start &BioLock Agent automatically when I sign in to Windows"; GroupDescription: "Session protection:"

[Files]
Source: "{#StagedAppDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\BioLock"; Filename: "{app}\BioLock.Desktop.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\BioLock"; Filename: "{app}\BioLock.Desktop.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "BioLockAgent"; ValueData: """{app}\BioLock.Agent.exe"""; Tasks: startupagent; Flags: uninsdeletevalue

[Run]
Filename: "{app}\BioLock.Agent.exe"; Flags: nowait runhidden skipifsilent
Filename: "{app}\BioLock.Desktop.exe"; Description: "Launch BioLock"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM BioLock.Desktop.exe /F"; Flags: runhidden; RunOnceId: "KillDesktop"
Filename: "taskkill.exe"; Parameters: "/IM BioLock.Agent.exe /F"; Flags: runhidden; RunOnceId: "KillAgent"
