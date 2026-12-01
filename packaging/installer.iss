; MCP app - Inno Setup 6 script. Built by packaging\build.ps1:
;   ISCC.exe /DAppVersion=0.4.0 packaging\installer.iss
;
; * Per-user install, no admin rights: %LOCALAPPDATA%\Programs\MCP app
; * Start menu shortcut, optional desktop shortcut
; * AppMutex: setup/uninstall asks to quit a running MCP app first
; * Uninstall removes the autostart value (HKCU\...\Run\MCPApp)
; * User data (%APPDATA%\MCPApp: settings, token, audit log) is kept on uninstall
;
; This file is ASCII on purpose (Inno Setup reads BOM-less files as ANSI).
; Russian wizard texts come from compiler:Languages\Russian.isl.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#define AppName "MCP app"
#define AppExe "MCPApp.exe"

[Setup]
AppId={{8F3C2A71-4D5E-4B9A-9C61-2E7A1D0B5F43}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppName}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
AppMutex=MCPApp-Running
CloseApplications=yes
OutputDir=..\dist
OutputBaseFilename=MCPApp-Setup-{#AppVersion}
SetupIconFile=..\build\MCPApp.ico
LicenseFile=..\LICENSE
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\MCPApp\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; Old _internal and third-party notices from a previous version must not mix with the new one.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\licenses-and-source"

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; Autostart is turned on from inside the app; here we only make sure uninstall removes it.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "MCPApp"; Flags: uninsdeletevalue dontcreatekey
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "MCPAppUpdaterRecovery"; Flags: uninsdeletevalue dontcreatekey

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[CustomMessages]
english.VCRuntimeRequired=Install the official Microsoft Visual C++ Redistributable (x64, v14.44 or newer) before installing MCP App. Download: https://aka.ms/vc14/vc_redist.x64.exe
russian.VCRuntimeRequired=Install the official Microsoft Visual C++ Redistributable (x64, v14.44 or newer) before installing MCP App. Download: https://aka.ms/vc14/vc_redist.x64.exe

[Code]
function InitializeSetup(): Boolean;
var
  Installed, Major, Minor: Cardinal;
begin
  Result := RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', Installed) and (Installed = 1) and
            RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Major', Major) and
            RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Minor', Minor) and
            ((Major > 14) or ((Major = 14) and (Minor >= 44))) and
            FileExists(ExpandConstant('{sys}\msvcp140.dll')) and FileExists(ExpandConstant('{sys}\msvcp140_1.dll')) and
            FileExists(ExpandConstant('{sys}\msvcp140_2.dll')) and FileExists(ExpandConstant('{sys}\vcruntime140.dll')) and
            FileExists(ExpandConstant('{sys}\vcruntime140_1.dll'));
  if not Result then
    SuppressibleMsgBox(CustomMessage('VCRuntimeRequired'), mbError, MB_OK, IDOK);
end;
