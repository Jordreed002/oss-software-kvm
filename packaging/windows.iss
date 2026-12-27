#ifndef AppVersion
  #error The Cargo package version is required
#endif

[Setup]
AppId=org.software-kvm.Switchboard
AppName=Switchboard
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Switchboard\app
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\switchboard.exe
CloseApplications=no
RestartApplications=no
SignTool=switchboard
SignedUninstaller=yes
OutputDir=..\target\packages
OutputBaseFilename=Switchboard-{#AppVersion}-windows-x64

[Files]
Source: "..\target\unsigned\switchboard.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\Switchboard"; Filename: "{app}\switchboard.exe"
