# Changelog

All notable changes to **DualLoginCP** will be documented in this file.

## [1.0.1] - 2026-12-30

### Added
- **Bilingual English / Vietnamese Installer & Scripts:**
  - `installer\DualLoginCP.iss` now defaults to clean **English** with a language selector (`English` / `Tiếng Việt`) at setup launch and passes the chosen language to the post-install wizard and Start Menu shortcut.
  - `scripts\set-pin.ps1` and `scripts\update-credentials.ps1` now default to English prompts and support `-Lang en|vi` with zero changes to underlying cryptographic or validation logic.
- **Read-Only Pre-Reboot Health Check (`scripts\dual-login-doctor.ps1`):**
  - Verifies `DualLoginCP.dll` in `System32`, Provider/Filter/CLSID Registry registrations, `DualLoginPinTool.exe --status`, TPM 2.0 (`useTpm=1`) vs DPAPI fallback, `RecoveryMode`, Microsoft Account Windows Hello compatibility reminder, BitLocker status, and `uninstall_winpe.bat` availability without modifying Registry or system files.
  - Packaged in the installer with a dedicated Start Menu shortcut (**DualLoginCP - Health Check (Doctor)**).

### Changed
- **Unchanged C++ Core:** `DualLoginCP.dll` and `DualLoginPinTool.exe` core logic remain identical to `v1.0.0`.
- Updated `README.md` and `README.vi.md` to reference `v1.0.1`, document `dual-login-doctor.ps1`, and clarify SignPath Foundation re-application plans under Build Provenance & Transparency.

## [1.0.0] - 2026-12-30

### Added
- **Single-Field Dual-Account Credential Provider** for Windows 10/11 x64 (`CPUS_LOGON` & `CPUS_UNLOCK_WORKSTATION`), supporting both Local accounts (`.`) and Microsoft Accounts (`MicrosoftAccount`).
- **100% Registry-driven configuration:** `DualLoginCP.dll` contains zero personal data; all account metadata, hashes, and encrypted vaults are stored under `HKLM\SOFTWARE\DualLoginCP` with strict `SYSTEM` + `Administrators` ACL.
- **Quick PIN Auto-Logon:** Multi-layer vault (`PBKDF2-HMAC-SHA256` 150,000 iterations + `AES-256-GCM` + `TPM 2.0 RSA-OAEP` + `DPAPI Machine Scope`) enabling instant sign-in without pressing Enter.
- **3 Configurable Password Recovery Modes** (`HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode`):
  - `Hybrid` (Recommended): combines `SilentFallback` and `ContextualRecovery`.
  - `SilentFallback`: silent probe state machine (`GetSerialization` -> `ReportResult` -> `CredentialsChanged`), prioritizing `LastSuccessSlot`.
  - `ContextualRecovery`: locks tile context to the matched account when an old password fails LSA and prompts directly at the password field.
- **Unified `Update Password & PIN` Tool (`scripts\update-credentials.ps1` + upgraded `DualLoginPinTool.exe`):**
  - Supports updating Slot 1, Slot 2, or both.
  - Auto-detects `PinNeedsResync = 1`.
  - Supports PIN-only rotation (decrypting real password strictly in RAM and wiping with `SecureZeroMemory`) as well as full Windows password + PIN resync.
- **Safety & Security Controls:**
  - `CSampleFilter::Filter` strictly ignores `CPUS_CREDUI` (UAC remains untouched) and passes through completely when no valid slot is configured in Registry.
  - Deferred `PinVault::ResetLockoutState` strictly inside `ReportResult` when `ntsStatus == STATUS_SUCCESS`.
  - Automatic `PinNeedsResync = 1` flag per slot after password auto-sync.
  - Exponential backoff (`2s -> 5s -> 15s -> 60s`), 5-attempt persistent lockout, Reboot Lock via volatile Registry key, and sanitized audit log (`C:\ProgramData\DualLoginCP\audit.log`).
- **Inno Setup Installer (`installer\DualLoginCP.iss`), WinPE Rescue Package (`uninstall_winpe.bat`), and GitHub Actions CI/Release workflow.**
