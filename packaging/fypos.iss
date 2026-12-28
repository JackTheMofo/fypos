; Inno Setup script for packaging FYPOS as FYPOS-Setup.exe.
; Build on Windows with: iscc packaging\fypos.iss

#define AppName "FYPOS"
#define AppPublisher "FYPOS"
#define DaemonExe "fypos-daemon.exe"
#define UiExe "fypos-ui.exe"

; Read [workspace.package] version from ..\Cargo.toml as the single version source.
#define public CargoFile FileOpen(AddBackslash(SourcePath) + "..\Cargo.toml")
#if !CargoFile
  #error "Failed to open ..\Cargo.toml to read version"
#endif
#define public InWsPkg 0
#define public AppVersion ""
#define public LineIdx 0
#sub ParseCargoVersionLine
  #define CargoLine Trim(FileRead(CargoFile))
  #if Pos("[workspace.package]", CargoLine) == 1
    #define public InWsPkg 1
  #elif Copy(CargoLine, 1, 1) == "["
    #define public InWsPkg 0
  #elif InWsPkg && (Copy(CargoLine, 1, 7) == "version")
    #define EqPos Pos("=", CargoLine)
    #if EqPos > 0 && Trim(Copy(CargoLine, 1, EqPos - 1)) == "version"
      #define Q1 Pos('"', CargoLine)
      #if Q1 > 0
        #define AfterQ1 Copy(CargoLine, Q1 + 1, Len(CargoLine))
        #define Q2 Pos('"', AfterQ1)
        #if Q2 > 0
          #define public AppVersion Copy(AfterQ1, 1, Q2 - 1)
        #endif
      #endif
    #endif
  #endif
#endsub
#for {LineIdx = 0; !FileEof(CargoFile) && AppVersion == ""; LineIdx++} \
  ParseCargoVersionLine
#expr FileClose(CargoFile)
#if AppVersion == ""
  #error "Could not find [workspace.package] version in ..\Cargo.toml"
#endif

[Setup]
AppId={{8F6D6E4A-2B9A-4D7E-A7B8-3F0F9A1C5D2E}
AppName={#AppName}
AppVerName={#AppName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}
UninstallDisplayName={#AppName}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
OutputBaseFilename=FYPOS-Setup
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
SetupIconFile=..\crates\fypos-ui\assets\fypos.ico
UninstallDisplayIcon={app}\{#UiExe}
CloseApplications=yes
CloseApplicationsFilter={#UiExe},{#DaemonExe}
RestartApplications=no

[Files]
Source: "..\target\release\{#DaemonExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\{#UiExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\specs\decoys.toml"; DestDir: "{app}\specs"; Flags: ignoreversion
Source: "..\specs\whitelist.toml"; DestDir: "{app}\specs"; Flags: ignoreversion
Source: "..\crates\fypos-ui\assets\fypos.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\crates\fypos-ui\assets\icon-small-bold-256.png"; DestDir: "{app}"; DestName: "fypos-toast.png"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\FYPOS"
Name: "{commonappdata}\FYPOS\quarantine"

[Registry]
Root: HKLM; Subkey: "SOFTWARE\Classes\AppUserModelId\FYPOS"; ValueType: string; ValueName: "DisplayName"; ValueData: "FYPOS"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Classes\AppUserModelId\FYPOS"; ValueType: string; ValueName: "IconUri"; ValueData: "{app}\fypos-toast.png"

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#UiExe}"; AppUserModelID: "FYPOS"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#UiExe}"; AppUserModelID: "FYPOS"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Run]
Filename: "{app}\{#DaemonExe}"; Parameters: "--lock-data-dir"; Flags: runhidden waituntilterminated; StatusMsg: "Securing FYPOS data directory permissions..."
Filename: "schtasks.exe"; Parameters: "/Create /TN ""FYPOS"" /SC ONLOGON /RL HIGHEST /TR ""\""{app}\{#DaemonExe}\"" --daemon"" /F"; Flags: runhidden waituntilterminated; StatusMsg: "Registering FYPOS elevated startup task..."
Filename: "{app}\{#UiExe}"; Description: "Launch FYPOS"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\specs"
Type: dirifempty; Name: "{app}"

[Code]
procedure ExecHidden(const FileName, Params: string);
var
  ResultCode: Integer;
begin
  Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure StopRunningFypos();
var
  DaemonExe: string;
begin
  { 1. Close the UI so it cannot write config or launch the daemon. }
  ExecHidden(ExpandConstant('{sys}\taskkill.exe'), '/IM {#UiExe} /F');

  { 2. Ask the running daemon to exit cleanly (stops its ETW session first). }
  DaemonExe := ExpandConstant('{app}\{#DaemonExe}');
  if FileExists(DaemonExe) then
    ExecHidden(DaemonExe, '--stop');

  { 3. Belt-and-suspenders for older installs without --stop or orphaned sessions. }
  ExecHidden(ExpandConstant('{sys}\taskkill.exe'), '/IM {#DaemonExe} /F');
  ExecHidden(ExpandConstant('{sys}\logman.exe'), 'stop FYPOS-FileMonitor -ets');

  { Allow Windows to release executable file locks before overwrite or deletion. }
  Sleep(500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
begin
  StopRunningFypos();
  Result := '';
end;

function HasUninstallFlag(const FlagName: string): Boolean;
var
  I: Integer;
  UpperFlag: string;
begin
  Result := False;
  UpperFlag := UpperCase(FlagName);
  for I := 1 to ParamCount do
  begin
    if UpperCase(ParamStr(I)) = UpperFlag then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure CleanupRuntimeDataFiles(const DataDir: string);
begin
  DeleteFile(AddBackslash(DataDir) + 'daemon_status.json');
  DeleteFile(AddBackslash(DataDir) + 'decoy_status.json');
  DeleteFile(AddBackslash(DataDir) + 'decoy_restore_state.json');
  DeleteFile(AddBackslash(DataDir) + 'daemon.log');
  DeleteFile(AddBackslash(DataDir) + 'daemon.log.old');
  DelTree(AddBackslash(DataDir) + 'decoy_commands', True, True, True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DaemonExe: string;
  DataDir: string;
  KeepData: Boolean;
begin
  if CurUninstallStep = usUninstall then
  begin
    { 1. Close UI, stop daemon, and stop its ETW session before touching decoys. }
    StopRunningFypos();

    { 2. Remove only unchanged FYPOS-planted decoys and remove autostart task/service. }
    DaemonExe := ExpandConstant('{app}\{#DaemonExe}');
    if FileExists(DaemonExe) then
      ExecHidden(DaemonExe, '--uninstall-all');

    { 3. Ensure scheduled task and any legacy Windows service are removed. }
    ExecHidden(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "FYPOS" /F');
    ExecHidden(ExpandConstant('{sys}\sc.exe'), 'stop FYPOS');
    ExecHidden(ExpandConstant('{sys}\sc.exe'), 'delete FYPOS');

    { 4. Remove per-user toast AppUserModelId registration. }
    RegDeleteKeyIncludingSubkeys(HKCU, 'SOFTWARE\Classes\AppUserModelId\FYPOS');

    { 5. Ask whether to keep event history and quarantine in ProgramData. }
    DataDir := ExpandConstant('{commonappdata}\FYPOS');
    if DirExists(DataDir) then
    begin
      if UninstallSilent then
        KeepData := not HasUninstallFlag('/PURGEDATA')
      else
        KeepData := MsgBox(
          'Do you want to keep your FYPOS event history and quarantined files in ' + DataDir + '?' + #13#10 + #13#10 +
          'Choose Yes to keep them, or No to delete all FYPOS data.',
          mbConfirmation,
          MB_YESNO
        ) = IDYES;

      if KeepData then
        CleanupRuntimeDataFiles(DataDir)
      else
        DelTree(DataDir, True, True, True);
    end;
  end;
end;
