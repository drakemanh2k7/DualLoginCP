# Security Policy

## Security Model & Cryptographic Architecture

**DualLoginCP** is designed to route a single Windows lock-screen password box to two Windows accounts (Local or Microsoft Account) while protecting stored Quick PIN vaults using a **3-layer defense-in-depth** architecture:

1. **Layer 1 — Key Derivation & Authenticated Encryption (PBKDF2 + AES-256-GCM):**
   - Each slot's real Windows password (UTF-16LE) is encrypted with `AES-256-GCM` using a 256-bit key derived from the user's Quick PIN via `PBKDF2-HMAC-SHA256` (150,000 iterations by default, configurable 100,000–300,000) with a random 128-bit salt and 96-bit nonce.
   - Plaintext PINs and plaintext Windows passwords are **never** stored on disk, in the Registry, or in logs.
   - Temporary plaintext buffers in RAM are wiped using `SecureZeroMemory`.

2. **Layer 2 — Hardware Binding (TPM 2.0 via `MS_PLATFORM_CRYPTO_PROVIDER`):**
   - A random 256-bit wrapping key encrypts the Layer 1 packet (`AES-256-GCM`) and is wrapped by a machine-scoped 2048-bit RSA-OAEP-SHA256 key persisted inside the system TPM (`DualLoginCP_MachineTpmKey`, protected with a `SYSTEM` + `Administrators` DACL).
   - If a machine has no TPM available, DualLoginCP falls back explicitly to DPAPI + PBKDF2 and logs the fallback status.

3. **Layer 3 — OS Machine Protection & Strict Access Control (DPAPI + ACL):**
   - The Layer 2 packet is sealed with `CryptProtectData(..., CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN)`.
   - All Registry keys under `HKLM\SOFTWARE\DualLoginCP` and the audit directory `C:\ProgramData\DualLoginCP` are protected with an explicit DACL (`D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)`) granting access **only** to `SYSTEM` and `BUILTIN\Administrators`.

## Anti-Brute-Force & Fail-Safe Guarantees

- **Shared Lockout & Exponential Backoff:** Failed submissions increment a shared counter (`2s -> 5s -> 15s -> 60s`). On the 5th failed attempt, Quick PINs are persistently locked out until a successful login with a full Windows password.
- **Reboot Lock:** A volatile Registry key (`HKLM\SOFTWARE\DualLoginCP\BootSession`) detects reboots. If the machine restarts while `FailCount > 0` or a backoff timer is pending, Quick PINs are locked immediately on the next boot.
- **Deferred Reset:** Lockout state is reset **only** inside `ReportResult` when Windows LSA confirms `STATUS_SUCCESS`.
- **UAC Protection & Anti-Lockout Filter:** `ICredentialProviderFilter` never filters `CPUS_CREDUI` (UAC prompts) and passes through completely on Logon/Unlock if no valid slot is configured in Registry.

## Limitations of Short Quick PINs

- A short Quick PIN (e.g., 4–6 characters) has inherently lower entropy than a full Windows password. Even with 150,000 PBKDF2 iterations, TPM binding, and `SYSTEM`/`Administrators` ACLs, an attacker who **already has `SYSTEM` or local `Administrator` privileges on the live machine** could attempt offline/online guessing against the vault.
- **Recommendations:**
  - Use a Quick PIN combining digits and symbols (e.g., 4 digits + 1 special character such as `1234@`) and keep both accounts' PINs distinct.
  - Enable **BitLocker** (with Recovery Key backed up externally) to protect offline disk extraction.
  - Keep standard daily accounts non-admin if maximum isolation is desired.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) to report the issue privately. Include:
- Affected version and Windows build (`winver`)
- Clear reproduction steps or proof-of-concept
- Potential impact assessment

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
