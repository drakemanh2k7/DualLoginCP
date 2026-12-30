; DualLoginCP Inno Setup Script (Windows 10 / 11 x64)
; Requires Inno Setup 6.x (ISCC.exe)

#ifndef AppVersion
  #define AppVersion "1.0.1"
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
ShowLanguageDialog=yes
UsePreviousLanguage=no
UninstallDisplayName=DualLoginCP ({#AppVersion})
UninstallDisplayIcon={app}\DualLoginPinTool.exe
LicenseFile=..\LICENSE

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "vi"; MessagesFile: "compiler:Default.isl,Vietnamese.isl"

[CustomMessages]
; --- English (Default) ---
en.RecTitle=Select Password Sync Mode (RecoveryMode)
en.RecSubTitle=Choose how DualLoginCP handles a Windows password change.
en.RecDesc=Your choice is saved to HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode. You can change it later using DualLoginPinTool.exe.
en.RecHybrid=Hybrid (Recommended) - Combines Method 1 + Method 2: typing a new password auto-syncs silently; typing an old password prompts inline for that account.
en.RecSilent=SilentFallback (Method 1) - Silently probes up to 2 accounts when a new password is entered, auto-updates hash and sets PinNeedsResync.
en.RecContextual=ContextualRecovery (Method 2) - Locks onto the matched account when an old password is rejected and prompts inline for the new password.
en.IconUpdateDesc=Update Windows Password or Quick PIN for DualLoginCP (Admin)
en.IconDoctorDesc=Run read-only pre-reboot health check for DualLoginCP (Admin)
en.IconUninstallDesc=Uninstall DualLoginCP and restore the default Windows sign-in screen
en.RunWizardDesc=Initial configuration for 2 accounts & Quick PINs
en.FinishedTitle=DualLoginCP installation is complete.
en.FinishedChecklistHeader=MANDATORY CHECKLIST BEFORE FIRST REBOOT:
en.FinishedItem1=  1. Back up your 48-digit BitLocker Recovery Key externally (if BitLocker is enabled).
en.FinishedItem2=  2. Keep the full Windows passwords of both accounts safely recorded.
en.FinishedItem3=  3. Copy uninstall_winpe.bat (from the install folder) onto a rescue USB drive.
en.FinishedItem4=  4. Run "DualLoginCP - Health Check (Doctor)" from Start Menu and verify a UAC prompt (cmd -> Run as administrator) before rebooting.
en.FinishedFooter=Click Finish to close Setup.

; --- Vietnamese ---
vi.RecTitle=Chon che do dong bo mat khau (RecoveryMode)
vi.RecSubTitle=Chon cach DualLoginCP xu ly khi ban doi mat khau Windows.
vi.RecDesc=Che do duoc chon se luu vao HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode. Ban co the doi lai sau bang DualLoginPinTool.exe.
vi.RecHybrid=Hybrid (Khuyen nghi) - Ket hop Cach 1 + Cach 2: Go pass moi tu do ngam; quen tay go pass cu se nhac dung ngu canh tai khoan.
vi.RecSilent=SilentFallback (Cach 1) - Tu dong do ngam toi da 2 tai khoan khi nhap mat khau moi, tu cap nhat hash va bat PinNeedsResync.
vi.RecContextual=ContextualRecovery (Cach 2) - Khi go pass cu bi tu choi, khoa dung tai khoan do va hien loi nhac nhap mat khau moi.
vi.IconUpdateDesc=Cap nhat Mat khau Windows hoac Quick PIN cho DualLoginCP (Admin)
vi.IconDoctorDesc=Chay kiem tra suc khoe he thong truoc khi khoi dong lai (Admin, chi doc)
vi.IconUninstallDesc=Go bo DualLoginCP va khoi phuc man hinh dang nhap goc cua Windows
vi.RunWizardDesc=Cau hinh ban dau cho 2 tai khoan & Quick PIN
vi.FinishedTitle=Cai dat DualLoginCP da hoan tat.
vi.FinishedChecklistHeader=CHECKLIST BAT BUOC TRUOC KHI KHOI DONG LAI MAY:
vi.FinishedItem1=  1. Sao luu BitLocker Recovery Key (48 so) ra ngoai may (neu co bat BitLocker).
vi.FinishedItem2=  2. Ghi nho / luu mat khau day du cua ca 2 tai khoan.
vi.FinishedItem3=  3. Chep san file uninstall_winpe.bat (trong thu muc cai dat) ra USB cuu ho.
vi.FinishedItem4=  4. Chay "DualLoginCP - Health Check (Doctor)" tu Start Menu va mo thu cmd -> Run as administrator de kiem tra UAC truoc khi restart.
vi.FinishedFooter=Nhan Finish de dong trinh cai dat.

[Files]
; Credential Provider DLL -> System32 (64-bit native)
Source: "..\src\x64\Release\DualLoginCP.dll"; DestDir: "{sys}"; Flags: ignoreversion restartreplace uninsrestartdelete
; CLI Tool, Scripts, Health Check, WinPE Rescue & Documentation -> Program Files\DualLoginCP
Source: "..\src\x64\Release\DualLoginPinTool.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\update-credentials.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\set-pin.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\dual-login-doctor.ps1"; DestDir: "{app}"; Flags: ignoreversion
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
; Start Menu shortcuts (elevated as Administrator)
Name: "{group}\DualLoginCP - Update Password & PIN"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File \""{app}\update-credentials.ps1\"" -Lang {code:GetSelectedLang}'"""; WorkingDir: "{app}"; Comment: "{cm:IconUpdateDesc}"
Name: "{group}\DualLoginCP - Health Check (Doctor)"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File \""{app}\dual-login-doctor.ps1\""'"""; WorkingDir: "{app}"; Comment: "{cm:IconDoctorDesc}"
Name: "{group}\Uninstall DualLoginCP"; Filename: "{uninstallexe}"; Comment: "{cm:IconUninstallDesc}"

[Run]
; Apply strict ACL on Config key via DualLoginPinTool
Filename: "{app}\DualLoginPinTool.exe"; Parameters: "--set-recovery-mode {code:GetSelectedRecoveryMode}"; Flags: runhidden waituntilterminated
; Launch initial 2-account & Quick PIN configuration wizard at the end of installation
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoExit -ExecutionPolicy Bypass -File ""{app}\set-pin.ps1"" -RecoveryMode {code:GetSelectedRecoveryMode} -Lang {code:GetSelectedLang}"; WorkingDir: "{app}"; Description: "{cm:RunWizardDesc}"; Flags: waituntilterminated

[Code]
var
  RecoveryModePage: TInputOptionWizardPage;

function GetSelectedLang(Param: String): String;
begin
  if ActiveLanguage = 'vi' then
    Result := 'vi'
  else
    Result := 'en';
end;

procedure InitializeWizard;
begin
  RecoveryModePage := CreateInputOptionPage(
    wpSelectDir,
    ExpandConstant('{cm:RecTitle}'),
    ExpandConstant('{cm:RecSubTitle}'),
    ExpandConstant('{cm:RecDesc}'),
    True,
    False
  );

  RecoveryModePage.Add(ExpandConstant('{cm:RecHybrid}'));
  RecoveryModePage.Add(ExpandConstant('{cm:RecSilent}'));
  RecoveryModePage.Add(ExpandConstant('{cm:RecContextual}'));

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
      ExpandConstant('{cm:FinishedTitle}') + #13#10 + #13#10 +
      ExpandConstant('{cm:FinishedChecklistHeader}') + #13#10 +
      ExpandConstant('{cm:FinishedItem1}') + #13#10 +
      ExpandConstant('{cm:FinishedItem2}') + #13#10 +
      ExpandConstant('{cm:FinishedItem3}') + #13#10 +
      ExpandConstant('{cm:FinishedItem4}') + #13#10 + #13#10 +
      ExpandConstant('{cm:FinishedFooter}');
  end;
end;
