; Decred Koban's Windows installer: a per-user Inno Setup 7.1.0 script wrapping
; the self-contained dcr-koban.exe release binary.
;
; Manual compilation from the repository root:
;   ISCC.exe --define=AppVersion=0.1.0
;            --define=SourceExe=C:\full\path\to\dcr-koban-v0.1.0-x86_64.exe
;            --output-dir=C:\somewhere\outside\the\tree
;            packaging\windows\dcr-koban.iss
;
; ASCII only. Comments sit on lines of their own.

#ifndef AppVersion
  #error Pass --define=AppVersion=X.Y.Z, the version of the exe being wrapped
#endif
#ifndef SourceExe
  #error Pass --define=SourceExe= with the full path of dcr-koban-vX.Y.Z-x86_64.exe
#endif
#ifndef DcroxideExe
  #error Pass --define=DcroxideExe= with the full path of dcroxide.exe
#endif

[Setup]
AppId=DecredKoban.DecredKoban
AppName=Decred Koban
AppVersion={#AppVersion}
AppPublisher=The Decred Koban developers
AppPublisherURL=https://koban.dcr.pw/
AppSupportURL=https://github.com/jzbz/dcr-koban/issues
AppUpdatesURL=https://github.com/jzbz/dcr-koban/releases
AppCopyright=Copyright (c) 2026 The Decred Koban developers
UninstallDisplayName=Decred Koban
UninstallDisplayIcon={app}\dcr-koban.exe
VersionInfoVersion={#AppVersion}

PrivilegesRequired=lowest
DefaultDirName={autopf}\Decred Koban
DisableDirPage=yes
DisableProgramGroupPage=yes

SetupArchitecture=x64
MinVersion=10.0

SetupIconFile=..\icons\pw.dcr.Koban.ico
WizardStyle=modern dynamic
Compression=lzma2/max
OutputBaseFilename=dcr-koban-v{#AppVersion}-x86_64-setup
CloseApplications=yes

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "dcr-koban.exe"; Flags: ignoreversion notimestamp
Source: "{#DcroxideExe}"; DestDir: "{app}"; DestName: "dcroxide.exe"; Flags: ignoreversion notimestamp

[Icons]
Name: "{autoprograms}\Decred Koban"; Filename: "{app}\dcr-koban.exe"; WorkingDir: "{app}"; Comment: "Pure-Rust Decred desktop wallet"

[Registry]
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\dcr-koban.exe"; ValueType: string; ValueName: ""; ValueData: "{app}\dcr-koban.exe"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\decred"; ValueType: string; ValueName: ""; ValueData: "URL:Decred Payment Protocol"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\decred"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\decred\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\dcr-koban.exe,0"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\decred\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\dcr-koban.exe"" ""%1"""; Flags: uninsdeletekey

[Run]
Filename: "{app}\dcr-koban.exe"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,Decred Koban}"; Flags: nowait postinstall skipifsilent

; No [UninstallDelete] section, and there must never be one: wallet databases,
; backups, and settings live outside {app} in %APPDATA%\dcr-koban and must
; never be deleted by uninstalling the application binary.
