; Build on Windows after PyInstaller onedir. Unsigned setup: owner must verify and sign before wide distribution.
#define MyAppName "SOUIE"
#define MyAppVersion "1.0.0"
[Setup]
DisableWelcomePage=no
LicenseFile=..\LICENSE
DisableDirPage=no
AppId={{7C2B2C00-3442-4F5D-914A-29D7B5C2E010}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Smondal
AppCopyright=Copyright (C) 2027 Smondal
VersionInfoCompany=SOUIE
VersionInfoCopyright=Copyright (C) 2027 Smondal
DefaultDirName={localappdata}\SOUIE\native
DefaultGroupName=SOUIE
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputDir=..\release
OutputBaseFilename=SOUIE-1.0.0-Windows-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\SOUIE.exe
[Files]
Source: "..\dist\SOUIE\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
[Icons]
Name: "{group}\SOUIE"; Filename: "{app}\SOUIE.exe"
Name: "{group}\Uninstall SOUIE"; Filename: "{uninstallexe}"
[Run]
Filename: "{app}\SOUIE.exe"; Description: "Launch SOUIE"; Parameters: "--auto"; Flags: postinstall nowait skipifsilent
