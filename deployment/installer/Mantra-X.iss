; Mantra-X desktop installer - Inno Setup 6
; Output: C:\Users\Bag-5\Downloads\Mantra-X-Setup-1.0.0.exe
; Ships the Tauri desktop shell + frozen backend + NSSM service scripts.
; Secrets are NEVER bundled: a template .env is created on first service
; install under %ProgramData%\Mantra-X\.env for the user to fill in.

#define MyAppName "Mantra-X"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Mantra-X"
#define MyAppExeName "mantra-x-desktop.exe"
#define RepoRoot "C:\Users\Bag-5\Downloads\Juliet's Final Year\Main\Mantra-X"

[Setup]
AppId={{4D414E54-5241-5850-4150-000000000001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Mantra-X
DefaultGroupName=Mantra-X
DisableProgramGroupPage=yes
OutputDir=C:\Users\Bag-5\Downloads
OutputBaseFilename=Mantra-X-Setup-{#MyAppVersion}
SetupIconFile={#RepoRoot}\docs\brand\icon.ico
WizardImageFile={#RepoRoot}\docs\brand\installer-banner.bmp
WizardSmallImageFile={#RepoRoot}\docs\brand\installer-small.bmp
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion=1.0.0
VersionInfoDescription=Mantra-X hybrid phishing detection installer

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "startupicon"; Description: "Start Mantra-X at Windows login"; GroupDescription: "Additional shortcuts:"

[Files]
; Desktop shell
Source: "{#RepoRoot}\desktop\tauri\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\docs\brand\icon.ico"; DestDir: "{app}"; Flags: ignoreversion
; Frozen backend (PyInstaller one-folder build)
Source: "{#RepoRoot}\packaging\dist\mantra-x-api\*"; DestDir: "{app}\backend"; Flags: ignoreversion recursesubdirs createallsubdirs
; Service management (NSSM binary is machine-local, gitignored, copied at build time)
Source: "{#RepoRoot}\deployment\windows\install-services.ps1"; DestDir: "{app}\deployment\windows"; Flags: ignoreversion
Source: "{#RepoRoot}\deployment\windows\uninstall-services.ps1"; DestDir: "{app}\deployment\windows"; Flags: ignoreversion
Source: "{#RepoRoot}\deployment\windows\tools\nssm.exe"; DestDir: "{app}\deployment\windows\tools"; Flags: ignoreversion
Source: "{#RepoRoot}\deployment\README-SETUP.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\.env.example"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Mantra-X"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\Mantra-X"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{autostartup}\Mantra-X"; Filename: "{app}\{#MyAppExeName}"; Tasks: startupicon

[Run]
; Install + start the backend service (elevated via ShellExec runas in [Code] is
; not silent-friendly, so the postinstall entry uses normal elevation prompt).
Filename: "{app}\{#MyAppExeName}"; Description: "Launch Mantra-X"; Flags: nowait postinstall shellexec skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\deployment\windows\uninstall-services.ps1"" -Nssm ""{app}\deployment\windows\tools\nssm.exe"""; Flags: runascurrentuser waituntilterminated; RunOnceId: "MantraXUninstallService"
; Note: uninstall leaves %ProgramData%\Mantra-X untouched (.env, DB, logs).

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then begin
    { Elevate to register the Windows service; user sees a UAC prompt. }
    if ShellExec('runas', 'powershell.exe',
        '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\deployment\windows\install-services.ps1') +
        '" -BaseDir "' + ExpandConstant('{app}') + '" -Nssm "' + ExpandConstant('{app}\deployment\windows\tools\nssm.exe') + '"',
        '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      Log('MantraXApi service install exit code: ' + IntToStr(ResultCode))
    else
      Log('MantraXApi service install was cancelled or failed; run deployment\windows\install-services.ps1 manually as Administrator.');
  end;
end;
