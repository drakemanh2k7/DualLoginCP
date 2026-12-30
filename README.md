<div align="center">

<img src="docs/logo.png" alt="DualLoginCP Logo" width="112" />

# DualLoginCP

**Dual-Account Single-Password Windows Credential Provider for Windows 10 & Windows 11 (x64)**

One clean password box on `LogonUI`. Route seamlessly into either of two independent Windows accounts (Local or Microsoft Account) via **Quick PIN auto-logon** or **full Windows password** — with **0% personal data compiled into the DLL**, **100% offline execution**, and **full UAC & WinPE rescue safety**.

<p>
  <strong>🌐 Language:</strong>
  <b>English</b> &nbsp;|&nbsp;
  <a href="README.vi.md">Tiếng Việt</a>
</p>

<p>
  <a href="https://github.com/drakemanh2k7/DualLoginCP/releases"><img src="https://img.shields.io/github/v/tag/drakemanh2k7/DualLoginCP?sort=semver&label=release&style=flat-square&color=2563eb" alt="Latest Release" /></a>
  <a href="https://github.com/drakemanh2k7/DualLoginCP/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/drakemanh2k7/DualLoginCP/build.yml?style=flat-square&label=GitHub%20Actions%20Build" alt="CI Build" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0ea5e9?style=flat-square" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/network-100%25%20Offline-16a34a?style=flat-square" alt="100% Offline" />
  <a href="#build-provenance--transparency"><img src="https://img.shields.io/badge/provenance-GitHub%20Attestations-6366f1?style=flat-square" alt="GitHub Artifact Attestations" /></a>
</p>

</div>

---

<p align="center">
  <img src="docs/demo.gif" alt="DualLoginCP Live Demo" width="100%" />
</p>

<p align="center">
  <a href="https://youtu.be/Dk0s8TAKQT8">
    <img src="https://img.shields.io/badge/YouTube-Watch%20Full%20Demo%20%26%20Windows%2011%20Installation%20Walkthrough%20(1%3A41)-FF0000?style=for-the-badge&logo=youtube&logoColor=white" alt="Watch Full Demo & Windows 11 Installation Walkthrough on YouTube (1:41)" />
  </a>
</p>

<p align="center">
  <img src="docs/banner-preview.png" alt="DualLoginCP Single-Field Dual-Account Lock Screen Overview" width="100%" />
</p>

---

## Why DualLoginCP?

On a standard Windows sign-in screen, every local or Microsoft account is listed openly in the bottom-left corner. If you want a **minimal, privacy-conscious lock screen** that keeps two separate Windows workspaces (for example, *Work* vs. *Personal*) behind **a single anonymous password box**, DualLoginCP replaces the visible user list at `CPUS_LOGON` and `CPUS_UNLOCK_WORKSTATION` with one clean tile:

- **Quick PIN Instant Auto-Logon (No Enter Needed):** Type Quick PIN #1 or Quick PIN #2 to sign in immediately into the matching Windows account. The real Windows password is decrypted strictly in RAM from a 3-layer hardware-bound vault (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `TPM 2.0` + `DPAPI`) and wiped with `SecureZeroMemory`.
- **Full Windows Password Support (Local & Microsoft Account):** Type the full Windows password of either account and press **Enter** to authenticate directly with Windows LSA — supporting both Local accounts (`.`) and Microsoft Accounts (`MicrosoftAccount`).
- **0% Personal Data in the Binary:** `DualLoginCP.dll` is completely generic and identical for everyone. All account metadata, SHA-256 hashes, and encrypted vaults live in `HKLM\SOFTWARE\DualLoginCP` with a strict DACL granting access **only to `SYSTEM` and `Administrators`**.
- **Built for Safety First:**
  - **100% Open Source & Cryptographically Verifiable CI:** Built automatically on public GitHub Actions with **GitHub Artifact Attestations (SLSA Build Provenance)** and `SHA256SUMS.txt`.
  - **100% Offline / Zero Telemetry:** No sockets, no HTTP requests, no analytics, no cloud storage.
  - **UAC Untouched & Auto Pass-Through:** `ICredentialProviderFilter` **never filters `CPUS_CREDUI`** (UAC prompts remain 100% native) and automatically passes through to Windows' default logon screen if no valid slot is configured in Registry.
  - **Offline Rescue Ready:** Ships with a dedicated `DualLoginCP-WinPE-Rescue` package (`uninstall_winpe.bat`) with explicit **BitLocker** unlock instructions.

---

## Architecture & Security Model

<p align="center">
  <img src="docs/architecture.png" alt="DualLoginCP Authentication Flow and 3-Layer Vault Architecture" width="100%" />
</p>

- **3-Layer Defense-in-Depth Vault:** `PBKDF2-HMAC-SHA256` (150,000 iterations, random 128-bit salt) → `AES-256-GCM` → `TPM 2.0` 2048-bit RSA-OAEP-SHA256 (`MS_PLATFORM_CRYPTO_PROVIDER`, graceful DPAPI fallback on non-TPM machines) → `DPAPI` machine scope + strict `SYSTEM`/`Administrators` Registry DACL.
- **Anti-Brute-Force & Reboot Lock:** Shared failure counter across both slots with exponential backoff (`2s → 5s → 15s → 60s`), persistent Quick PIN lockout on the 5th failed attempt until a full-password logon succeeds, and a volatile Registry key (`HKLM\SOFTWARE\DualLoginCP\BootSession`) that locks Quick PINs immediately if the machine reboots mid-backoff.
- **Deferred LSA Reset:** Lockout state resets **only** inside `ReportResult` once Windows LSA confirms `STATUS_SUCCESS`.

See [SECURITY.md](SECURITY.md) for the complete threat model, cryptographic specification, and vulnerability disclosure policy.

---

## Password Sync Modes (`RecoveryMode`) Comparison

When you change the Windows password of one of your two accounts, DualLoginCP handles synchronization according to `HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode` (selectable during `.exe` installation or source build):

| Mode (`RecoveryMode`) | Behavior After a Windows Password Change | Pros | Best For |
| :--- | :--- | :--- | :--- |
| **`Hybrid`** *(Recommended)* | **Type the new password** → silently probes up to 2 slots (Method 1).<br>**Accidentally type the old password** → locks onto that exact account and prompts for the new password inline (Method 2). | Most flexible; whether you remember or forget that you changed your password, it auto-syncs the new `PasswordHash` and flags `PinNeedsResync = 1`. | **Most users** |
| **`SilentFallback`** *(Method 1)* | Uses a native `GetSerialization` → `ReportResult` → `CredentialsChanged` state machine (no `LogonUserW`, works natively with Microsoft Accounts), prioritizing `LastSuccessSlot` and probing up to 2 slots. | Seamless sign-in when typing the new password, automatically updating the stored hash. | Users who always enter the new password after a change |
| **`ContextualRecovery`** *(Method 2)* | Old password matches stored hash, but Windows LSA returns `STATUS_LOGON_FAILURE` → locks onto that specific account and displays *"Password for [User] has changed. Enter your new password to sync."* | Never probes the alternate slot; explicitly shows which account needs resyncing. | Users who prefer strict zero cross-slot probing |

> **Note after automatic password sync:** The newly synced slot automatically sets `PinNeedsResync = 1` (temporarily skipping its old Quick PIN so stale credentials are never sent). After signing into Desktop, open **Start Menu → `DualLoginCP - Update Password & PIN`** to re-seal your Quick PIN.

---

## Quick Installation (Recommended)

1. Download `DualLoginCP-Setup-v1.0.1-x64.exe`, `DualLoginCP-WinPE-Rescue-v1.0.1.zip`, and `SHA256SUMS.txt` from [**GitHub Releases**](https://github.com/drakemanh2k7/DualLoginCP/releases).
2. Verify file integrity using `SHA256SUMS.txt` (see the SmartScreen & `Get-FileHash` section below).
3. Run `DualLoginCP-Setup-v1.0.1-x64.exe` as **Administrator**:
   - Select your preferred installer language (**English** by default, or **Tiếng Việt**).
   - Choose **1 of the 3 `RecoveryMode` options** (`Hybrid` is selected by default).
   - The installer copies `DualLoginCP.dll` to `System32`, installs `DualLoginPinTool.exe` and helper scripts to `C:\Program Files\DualLoginCP\`, registers the Provider & Filter CLSIDs, and creates Start Menu shortcuts.
   - At the end of setup, the initial configuration wizard opens automatically to configure your 2 accounts and Quick PINs.
4. **Pre-reboot health check (recommended):** Open **Start Menu → `DualLoginCP - Health Check (Doctor)`** (or run `powershell -ExecutionPolicy Bypass -File "C:\Program Files\DualLoginCP\dual-login-doctor.ps1"` as Administrator) to run a read-only check of DLL, Registry, TPM 2.0, BitLocker, and Microsoft Account readiness before restarting.
5. **Updating passwords or rotating Quick PINs later:** Open **Start Menu → `DualLoginCP - Update Password & PIN`** (`update-credentials.ps1`, supports `-Lang en|vi`).

### Important Note for Microsoft Accounts (MSA) on Windows 11
Before signing out, open **Settings → Accounts → Sign-in options** and turn **OFF**:
> *"For improved security, only allow Windows Hello sign-in for Microsoft accounts on this device"*

---

## Windows SmartScreen ("Unknown publisher") & Integrity Verification

Because DualLoginCP is an independent open-source project published directly from GitHub Actions without a commercial Authenticode Code Signing certificate, Windows SmartScreen may display **"Windows protected your PC — Unknown publisher"** on first launch.

To verify that your downloaded files are genuine and unmodified:
1. **Verify SHA-256 Checksums (`SHA256SUMS.txt`):** Open PowerShell in your download folder and run:
   ```powershell
   Get-FileHash .\DualLoginCP-Setup-v1.0.1-x64.exe -Algorithm SHA256
   Get-FileHash .\DualLoginCP-WinPE-Rescue-v1.0.1.zip -Algorithm SHA256
   ```
   Compare the resulting `Hash` values against **`SHA256SUMS.txt`** from the same GitHub Release.
2. **Verify Cryptographic SLSA Build Provenance (GitHub CLI — `v1.0.1` and newer):**
   ```powershell
   gh attestation verify .\DualLoginCP-Setup-v1.0.1-x64.exe --owner drakemanh2k7
   ```
   This cryptographically proves via GitHub's Sigstore OIDC attestation that the binary was compiled unmodified on GitHub Actions directly from this public repository.
3. Once verified 100% (or after compiling directly from source below), click **More info → Run anyway** on the SmartScreen prompt to proceed.

---

## Build Provenance & Transparency

### Automated Public Builds & Attestations
- **GitHub Actions Only:** All release binaries (`.exe`, `.zip`) are compiled exclusively on public **GitHub Actions** ([`.github/workflows/build.yml`](.github/workflows/build.yml)) from `https://github.com/drakemanh2k7/DualLoginCP`. Locally compiled binaries are never published as releases.
- **GitHub Artifact Attestations (SLSA Provenance):** The CI workflow generates signed build provenance attestations (`actions/attest-build-provenance@v4`) for release binaries alongside `SHA256SUMS.txt`.
- **Microsoft Defender SmartScreen Submission:** Release installers are submitted to **Microsoft Security Intelligence (`wdsi/filesubmission`)** as clean open-source developer builds to minimize SmartScreen false positives.
- **Code Signing Status:** DualLoginCP is currently released without a commercial Authenticode code-signing certificate and plans to re-apply to **SignPath Foundation** once it meets community adoption criteria; in the meantime, users can verify official builds via `SHA256SUMS.txt`, GitHub Artifact Attestations, or compile directly from source.
- **Privacy Policy:** DualLoginCP operates **100% offline** on the local computer. The software **does not collect, store remotely, or transmit any user data, credentials, or telemetry** of any kind.

---

## Mandatory Checklist Before First Reboot

Before restarting your machine for the first time after installing DualLoginCP, confirm all 4 items:
1. **Back up your 48-digit BitLocker Recovery Key** externally (paper, phone, or Microsoft account) if BitLocker / Device Encryption is enabled.
2. **Keep the full Windows passwords** for both accounts safely recorded.
3. **Copy `uninstall_winpe.bat`** (from `C:\Program Files\DualLoginCP\` or `DualLoginCP-WinPE-Rescue-v1.0.1.zip`) onto a rescue USB drive.
4. **Run Health Check & Verify UAC:** Run **Start Menu → `DualLoginCP - Health Check (Doctor)`** and open Start → right-click `cmd` → **Run as administrator** to confirm the UAC dialog renders normally before rebooting.

---

## Build from Source

### Requirements
- Windows 10 / 11 x64
- Visual Studio 2022 or newer (or Build Tools) with **Desktop development with C++** and Windows 10/11 SDK
- *(Optional)* [Inno Setup 6](https://jrsoftware.org/isinfo.php) to package the `.exe` installer

### Build Steps
```powershell
# Interactive build script (prompts for default RecoveryMode)
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1

# Or pass RecoveryMode non-interactively:
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -RecoveryMode Hybrid
```
Compiled outputs are placed in `src\x64\Release\DualLoginCP.dll` and `src\x64\Release\DualLoginPinTool.exe`.

*(Optional static fallback build)* To compile static fallback hashes into the DLL, copy `src\ConfigHashes.example.h` to `src\ConfigHashes.h` (or run `scripts\gen-hash.ps1`) and build with `-UseStaticFallback`. **Never commit `src\ConfigHashes.h` to GitHub.**

---

## Uninstall & Offline Rescue (Safe Mode / WinPE + BitLocker)

### Method 1: Uninstall Directly in Windows or Safe Mode
- Open **Settings → Apps → Installed apps → DualLoginCP → Uninstall**, or select **Start Menu → Uninstall DualLoginCP**.

### Method 2: Offline Rescue via WinPE / WinRE Command Prompt
1. Boot into **WinRE** (*Hold Shift while clicking Restart → Troubleshoot → Advanced options → Command Prompt*) or a bootable **WinPE / Windows Setup USB** (`Shift+F10`).
2. **If your Windows partition uses BitLocker**, inspect drive letters and unlock the volume first:
   ```cmd
   manage-bde -status
   manage-bde -unlock C: -RecoveryPassword <your-48-digit-recovery-key>
   ```
   *(Replace `C:` with the actual drive letter containing `\Windows` inside WinPE/WinRE).*
3. Run `uninstall_winpe.bat` (from your rescue USB or `C:\Program Files\DualLoginCP\uninstall_winpe.bat`).
   The script automatically detects the Windows drive, removes `DualLoginCP.dll`, mounts the offline `SOFTWARE` hive, deletes all DualLoginCP Provider / Filter / CLSID / Config keys, and cleanly unmounts the hive.
4. Restart the PC — the standard Windows sign-in screen is immediately restored.

---

## Security, Changelog & License

- **Security Policy & Threat Model:** [SECURITY.md](SECURITY.md)
- **Version History:** [CHANGELOG.md](CHANGELOG.md)
- **License:** [MIT License](LICENSE)
