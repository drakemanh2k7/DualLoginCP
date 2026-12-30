; DualLoginCP Inno Setup Script (Windows 10 / 11 x64)
; Requires Inno Setup 6.x (ISCC.exe)

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{58FAC9DA-31E0-41C1-8B78-67F939C0B22B}
AppName=DualLoginCP
AppVersion={#AppVersion}
AppVerName=DualLoginCP {#AppVersion}
AppPublisher=DualLoginCP Open Source Contributors
AppPublisherURL=https://github.com/drakemanh2k7/DualLoginCP
AppSupportURL=https://github.com/drakemanh2k7/DualLoginCP/issues
DefaultDirName={autopf}\DualLoginCP
DefaultGroupName=DualLoginCP
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=DualLoginCP-Setup-v{#AppVersion}-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=DualLoginCP ({#AppVersion})
UninstallDisplayIcon={app}\DualLoginPinTool.exe
LicenseFile=..\LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; Credential Provider DLL -> System32 (64-bit native)
Source: "..\src\x64\Release\DualLoginCP.dll"; DestDir: "{sys}"; Flags: ignoreversion restartreplace uninsrestartdelete
; CLI Tool, Scripts, WinPE Rescue & Documentation -> Program Files\DualLoginCP
Source: "..\src\x64\Release\DualLoginPinTool.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\update-credentials.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\set-pin.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\uninstall_winpe.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\README_DEPLOY.txt"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; Register Credential Provider (CLSID_CSample)
Root: HKLM64; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{{58fac9da-31e0-41c1-8b78-67f939c0b22b}}"; ValueType: string; ValueName: ""; ValueData: "DualLoginCP"; Flags: uninsdeletekey
Root: HKCR64; Subkey: "CLSID\{{58fac9da-31e0-41c1-8b78-67f939c0b22b}}"; ValueType: string; ValueName: ""; ValueData: "DualLoginCP"; Flags: uninsdeletekey
Root: HKCR64; Subkey: "CLSID\{{58fac9da-31e0-41c1-8b78-67f939c0b22b}}\InprocServer32"; ValueType: string; ValueName: ""; ValueData: "DualLoginCP.dll"; Flags: uninsdeletekey
Root: HKCR64; Subkey: "CLSID\{{58fac9da-31e0-41c1-8b78-67f939c0b22b}}\InprocServer32"; ValueType: string; ValueName: "ThreadingModel"; ValueData: "Apartment"

; Register Credential Provider Filter (CLSID_CSampleFilter)
Root: HKLM64; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{{a227867c-51f9-4087-9068-5777ba4c8371}}"; ValueType: string; ValueName: ""; ValueData: "DualLoginCPFilter"; Flags: uninsdeletekey
Root: HKCR64; Subkey: "CLSID\{{a227867c-51f9-4087-9068-5777ba4c8371}}"; ValueType: string; ValueName: ""; ValueData: "DualLoginCPFilter"; Flags: uninsdeletekey
Root: HKCR64; Subkey: "CLSID\{{a227867c-51f9-4087-9068-5777ba4c8371}}\InprocServer32"; ValueType: string; ValueName: ""; ValueData: "DualLoginCP.dll"; Flags: uninsdeletekey
Root: HKCR64; Subkey: "CLSID\{{a227867c-51f9-4087-9068-5777ba4c8371}}\InprocServer32"; ValueType: string; ValueName: "ThreadingModel"; ValueData: "Apartment"

; Save selected Password Recovery Mode to HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode
Root: HKLM64; Subkey: "SOFTWARE\DualLoginCP"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "SOFTWARE\DualLoginCP\Config"; ValueType: string; ValueName: "RecoveryMode"; ValueData: "{code:GetSelectedRecoveryMode}"; Flags: uninsdeletekey

[Icons]
; Start Menu shortcut: DualLoginCP - Update Password & PIN (runs elevated as Administrator)
Name: "{group}\DualLoginCP - Update Password & PIN"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File \""{app}\update-credentials.ps1\""'"""; WorkingDir: "{app}"; Comment: "Cap nhat Mat khau Windows hoac Quick PIN cho DualLoginCP (Admin)"
Name: "{group}\Uninstall DualLoginCP"; Filename: "{uninstallexe}"; Comment: "Go bo DualLoginCP va khoi phuc man hinh dang nhap goc cua Windows"

[Run]
; Apply strict ACL on Config key via DualLoginPinTool
Filename: "{app}\DualLoginPinTool.exe"; Parameters: "--set-recovery-mode {code:GetSelectedRecoveryMode}"; Flags: runhidden waituntilterminated
; Launch initial 2-account & Quick PIN configuration wizard at the end of installation
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoExit -ExecutionPolicy Bypass -File ""{app}\set-pin.ps1"" -RecoveryMode {code:GetSelectedRecoveryMode}"; WorkingDir: "{app}"; Description: "Cau hinh ban dau cho 2 tai khoan & Quick PIN"; Flags: waituntilterminated

[Code]
var
  RecoveryModePage: TInputOptionWizardPage;

procedure InitializeWizard;
begin
  RecoveryModePage := CreateInputOptionPage(
    wpSelectDir,
    'Chon che do dong bo mat khau (Recovery Mode)',
    'Bat buoc chon 1 trong 3 che do dong bo khi ban doi mat khau Windows.',
    'Che do duoc chon se duoc luu vao HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode. Ban co the thay doi sau nay bang DualLoginPinTool.exe.',
    True,
    False
  );

  RecoveryModePage.Add('Hybrid (Khuyen nghi) - Ket hop Cach 1 + Cach 2: Go pass moi tu do ngam; quen tay go pass cu se nhac dung ngu canh.');
  RecoveryModePage.Add('SilentFallback (Cach 1) - Tu dong do ngam toi da 2 tai khoan khi nhap mat khau moi, tu cap nhat hash & bat PinNeedsResync.');
  RecoveryModePage.Add('ContextualRecovery (Cach 2) - Khi go pass cu bi tu choi, khoa dung tai khoan do va hien loi nhac nhap mat khau moi.');

  // Default to Hybrid (Recommended)
  RecoveryModePage.SelectedValueIndex := 0;
end;

function GetSelectedRecoveryMode(Param: String): String;
begin
  case RecoveryModePage.SelectedValueIndex of
    1: Result := 'SilentFallback';
    2: Result := 'ContextualRecovery';
  else
    Result := 'Hybrid';
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpFinished then
  begin
    WizardForm.FinishedLabel.Caption :=
      'Cai dat DualLoginCP da hoan tat.' + #13#10 + #13#10 +
      'CHECKLIST BAT BUOC TRUOC KHI KHOI DONG LAI MAY:' + #13#10 +
      '  1. Sao luu BitLocker Recovery Key (48 so) ra ngoai may (neu co bat BitLocker).' + #13#10 +
      '  2. Ghi nho / luu mat khau day du cua ca 2 tai khoan.' + #13#10 +
      '  3. Chep san file uninstall_winpe.bat (trong thu muc cai dat) ra USB cuu ho.' + #13#10 +
      '  4. Mo thu cmd -> Run as administrator de kiem tra hop thoai UAC hien binh thuong truoc khi restart.' + #13#10 + #13#10 +
      'Nhan Finish de dong trinh cai dat.';
  end;
end;
