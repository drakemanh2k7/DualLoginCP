# Changelog

All notable changes to **DualLoginCP** will be documented in this file.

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
