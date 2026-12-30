#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <dpapi.h>
#include <sddl.h>
#include <aclapi.h>
#include <strsafe.h>
#include <vector>
#include <string>

#include "Sha256Helper.h"
#include "AuditLog.h"

// Compile-time default recovery mode (overridable via Registry HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode)
// 0 = Hybrid (Recommended), 1 = SilentFallback, 2 = ContextualRecovery
#ifndef DUALLOGIN_DEFAULT_RECOVERY_MODE
#define DUALLOGIN_DEFAULT_RECOVERY_MODE 0
#endif

namespace PinVault
{
    static constexpr PCWSTR kRegRoot          = L"SOFTWARE\\DualLoginCP";
    static constexpr PCWSTR kRegConfig        = L"SOFTWARE\\DualLoginCP\\Config";
    static constexpr PCWSTR kRegSlot1         = L"SOFTWARE\\DualLoginCP\\Slot1";
    static constexpr PCWSTR kRegSlot2         = L"SOFTWARE\\DualLoginCP\\Slot2";
    static constexpr PCWSTR kRegState         = L"SOFTWARE\\DualLoginCP\\State";
    static constexpr PCWSTR kRegBootSession   = L"SOFTWARE\\DualLoginCP\\BootSession";
    static constexpr PCWSTR kTpmKeyName       = L"DualLoginCP_MachineTpmKey";
    static constexpr PCWSTR kStrictSddl       = L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

    static constexpr DWORD  kDefaultPbkdf2Iters = 150000;
    static constexpr DWORD  kMaxFailCount       = 5;
    static constexpr DWORD  kInnerMagic         = 0x314C4450; // 'PDL1'
    static constexpr DWORD  kOuterMagic         = 0x3150444D; // 'MDP1'

    // Exponential backoff seconds for fail_count = 1..4 (5 triggers full lockout)
    static constexpr DWORD kBackoffSchedule[4] = { 2, 5, 15, 60 };

    enum class RecoveryMode
    {
        Hybrid             = 0, // Method 1 (new password) + Method 2 (old password -> contextual prompt)
        SilentFallback     = 1, // Method 1 only: silent probe via GetSerialization -> ReportResult -> CredentialsChanged
        ContextualRecovery = 2, // Method 2 only: old password match fails LSA -> lock context & prompt for new password
    };

#pragma pack(push, 1)
    struct PinInnerHeader
    {
        DWORD magic;
        DWORD iterations;
        BYTE  salt[16];
        BYTE  nonce[12];
        BYTE  tag[16];
        DWORD ciphertextLen;
    };

    struct PinOuterHeader
    {
        DWORD magic;
        DWORD useTpm;
        DWORD wrappedKeyLen;
        BYTE  nonce[12];
        BYTE  tag[16];
        DWORD payloadLen;
    };
#pragma pack(pop)

    struct LockoutState
    {
        DWORD     failCount;
        bool      lockedOut;
        bool      pendingBackoff;
        ULONGLONG nextAllowedFileTime;
        DWORD     lastSuccessSlot;
    };

    struct SlotMetadata
    {
        bool         configured;
        DWORD        pinLength;
        bool         useTpm;
        bool         pinNeedsResync;
        std::wstring domain;
        std::wstring username;
        bool         hasPasswordHash;
        BYTE         passwordHash[32];
    };

    struct SecureWString
    {
        std::wstring value;
        ~SecureWString()
        {
            Clear();
        }
        void Clear()
        {
            if (!value.empty())
            {
                SecureZeroMemory(&value[0], value.size() * sizeof(wchar_t));
                value.clear();
            }
        }
    };

    inline PCWSTR RecoveryModeToString(RecoveryMode mode)
    {
        switch (mode)
        {
        case RecoveryMode::SilentFallback:     return L"SilentFallback";
        case RecoveryMode::ContextualRecovery: return L"ContextualRecovery";
        case RecoveryMode::Hybrid:
        default:                               return L"Hybrid";
        }
    }

    inline bool TryParseRecoveryMode(_In_opt_ PCWSTR str, _Out_ RecoveryMode &outMode)
    {
        if (str == nullptr)
        {
            return false;
        }
        if (_wcsicmp(str, L"Hybrid") == 0)
        {
            outMode = RecoveryMode::Hybrid;
            return true;
        }
        if (_wcsicmp(str, L"SilentFallback") == 0)
        {
            outMode = RecoveryMode::SilentFallback;
            return true;
        }
        if (_wcsicmp(str, L"ContextualRecovery") == 0)
        {
            outMode = RecoveryMode::ContextualRecovery;
            return true;
        }
        return false;
    }

    inline RecoveryMode GetCompileTimeDefaultRecoveryMode()
    {
#if DUALLOGIN_DEFAULT_RECOVERY_MODE == 1
        return RecoveryMode::SilentFallback;
#elif DUALLOGIN_DEFAULT_RECOVERY_MODE == 2
        return RecoveryMode::ContextualRecovery;
#else
        return RecoveryMode::Hybrid;
#endif
    }

    inline RecoveryMode LoadRecoveryMode()
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegConfig, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS)
        {
            wchar_t szMode[64] = {};
            DWORD cb = sizeof(szMode);
            if (RegGetValueW(hKey, nullptr, L"RecoveryMode", RRF_RT_REG_SZ, nullptr, szMode, &cb) == ERROR_SUCCESS)
            {
                RegCloseKey(hKey);
                RecoveryMode parsed = RecoveryMode::Hybrid;
                if (TryParseRecoveryMode(szMode, parsed))
                {
                    return parsed;
                }
                return GetCompileTimeDefaultRecoveryMode();
            }
            RegCloseKey(hKey);
        }
        return GetCompileTimeDefaultRecoveryMode();
    }

    inline HRESULT ApplyStrictRegistryAcl(_In_ PCWSTR subKeyPath)
    {
        PSECURITY_DESCRIPTOR pSD = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                kStrictSddl, SDDL_REVISION_1, &pSD, nullptr))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }

        BOOL bDaclPresent = FALSE;
        BOOL bDaclDefaulted = FALSE;
        PACL pDacl = nullptr;
        HRESULT hr = E_FAIL;

        if (GetSecurityDescriptorDacl(pSD, &bDaclPresent, &pDacl, &bDaclDefaulted) &&
            bDaclPresent && pDacl != nullptr)
        {
            std::wstring fullObj = L"MACHINE\\";
            fullObj += subKeyPath;
            DWORD err = SetNamedSecurityInfoW(
                &fullObj[0],
                SE_REGISTRY_KEY,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr,
                nullptr,
                pDacl,
                nullptr);
            hr = (err == ERROR_SUCCESS) ? S_OK : HRESULT_FROM_WIN32(err);
        }

        LocalFree(pSD);
        return hr;
    }

    inline HRESULT SaveRecoveryMode(RecoveryMode mode)
    {
        HKEY hRoot = nullptr;
        LONG rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, kRegRoot, 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hRoot, nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }
        RegCloseKey(hRoot);
        ApplyStrictRegistryAcl(kRegRoot);

        HKEY hCfg = nullptr;
        rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, kRegConfig, 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hCfg, nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }

        PCWSTR modeStr = RecoveryModeToString(mode);
        rc = RegSetValueExW(
            hCfg,
            L"RecoveryMode",
            0,
            REG_SZ,
            reinterpret_cast<const BYTE *>(modeStr),
            static_cast<DWORD>((wcslen(modeStr) + 1) * sizeof(wchar_t)));
        RegCloseKey(hCfg);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }

        ApplyStrictRegistryAcl(kRegConfig);
        return S_OK;
    }

    inline ULONGLONG GetCurrentUtcFileTime()
    {
        FILETIME ft = {};
        GetSystemTimeAsFileTime(&ft);
        ULARGE_INTEGER uli = {};
        uli.LowPart  = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        return uli.QuadPart;
    }

    inline DWORD ComputeRemainingBackoffSeconds(const LockoutState &st)
    {
        if (st.lockedOut || st.nextAllowedFileTime == 0)
        {
            return 0;
        }
        ULONGLONG now = GetCurrentUtcFileTime();
        if (now >= st.nextAllowedFileTime)
        {
            return 0;
        }
        ULONGLONG diff100ns = st.nextAllowedFileTime - now;
        ULONGLONG secs = (diff100ns + 9999999ULL) / 10000000ULL;
        return (secs > 0xFFFFFFFFULL) ? 0xFFFFFFFFUL : static_cast<DWORD>(secs);
    }

    inline HRESULT EnsureBootSessionVolatileKey()
    {
        HKEY hKey = nullptr;
        LONG rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            kRegBootSession,
            0,
            nullptr,
            REG_OPTION_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            nullptr,
            &hKey,
            nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }

        DWORD active = 1;
        RegSetValueExW(hKey, L"Active", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&active), sizeof(active));
        RegCloseKey(hKey);
        return S_OK;
    }

    inline bool DoesBootSessionVolatileKeyExist()
    {
        HKEY hKey = nullptr;
        LONG rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            kRegBootSession,
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &hKey);
        if (rc == ERROR_SUCCESS)
        {
            RegCloseKey(hKey);
            return true;
        }
        return false;
    }

    inline HRESULT SaveLockoutState(const LockoutState &st)
    {
        HKEY hKey = nullptr;
        LONG rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            kRegState,
            0,
            nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            nullptr,
            &hKey,
            nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }

        DWORD dwLocked  = st.lockedOut ? 1u : 0u;
        DWORD dwPending = st.pendingBackoff ? 1u : 0u;

        RegSetValueExW(hKey, L"FailCount", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&st.failCount), sizeof(st.failCount));
        RegSetValueExW(hKey, L"LockedOut", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwLocked), sizeof(dwLocked));
        RegSetValueExW(hKey, L"PendingBackoff", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwPending), sizeof(dwPending));
        RegSetValueExW(hKey, L"NextAllowedFileTime", 0, REG_QWORD, reinterpret_cast<const BYTE *>(&st.nextAllowedFileTime), sizeof(st.nextAllowedFileTime));
        if (st.lastSuccessSlot == 1 || st.lastSuccessSlot == 2)
        {
            RegSetValueExW(hKey, L"LastSuccessSlot", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&st.lastSuccessSlot), sizeof(st.lastSuccessSlot));
        }

        RegCloseKey(hKey);
        return S_OK;
    }

    inline HRESULT SetLastSuccessSlot(int slotIndex)
    {
        if (slotIndex != 1 && slotIndex != 2)
        {
            return E_INVALIDARG;
        }
        HKEY hKey = nullptr;
        LONG rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            kRegState,
            0,
            nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            nullptr,
            &hKey,
            nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }
        DWORD dwSlot = static_cast<DWORD>(slotIndex);
        RegSetValueExW(hKey, L"LastSuccessSlot", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwSlot), sizeof(dwSlot));
        RegCloseKey(hKey);
        return S_OK;
    }

    inline int GetLastSuccessSlot()
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegState, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        {
            return 1;
        }
        DWORD dwSlot = 1;
        DWORD cb = sizeof(dwSlot);
        if (RegGetValueW(hKey, nullptr, L"LastSuccessSlot", RRF_RT_REG_DWORD, nullptr, &dwSlot, &cb) != ERROR_SUCCESS)
        {
            dwSlot = 1;
        }
        RegCloseKey(hKey);
        return (dwSlot == 2) ? 2 : 1;
    }

    // Loads lockout state AND enforces the mandatory Reboot Lock rule:
    // If FailCount > 0 or PendingBackoff == 1 across a reboot (volatile BootSession key vanished),
    // PIN is immediately locked out until 1 successful Full Password login.
    inline LockoutState LoadAndEnforceLockoutState()
    {
        LockoutState st = {};
        HKEY hKey = nullptr;
        LONG rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            kRegState,
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &hKey);

        if (rc == ERROR_SUCCESS)
        {
            DWORD cb = sizeof(DWORD);
            DWORD dwVal = 0;

            if (RegGetValueW(hKey, nullptr, L"FailCount", RRF_RT_REG_DWORD, nullptr, &dwVal, &cb) == ERROR_SUCCESS)
            {
                st.failCount = dwVal;
            }
            cb = sizeof(DWORD);
            if (RegGetValueW(hKey, nullptr, L"LockedOut", RRF_RT_REG_DWORD, nullptr, &dwVal, &cb) == ERROR_SUCCESS)
            {
                st.lockedOut = (dwVal != 0);
            }
            cb = sizeof(DWORD);
            if (RegGetValueW(hKey, nullptr, L"PendingBackoff", RRF_RT_REG_DWORD, nullptr, &dwVal, &cb) == ERROR_SUCCESS)
            {
                st.pendingBackoff = (dwVal != 0);
            }
            cb = sizeof(ULONGLONG);
            ULONGLONG qVal = 0;
            if (RegGetValueW(hKey, nullptr, L"NextAllowedFileTime", RRF_RT_REG_QWORD, nullptr, &qVal, &cb) == ERROR_SUCCESS)
            {
                st.nextAllowedFileTime = qVal;
            }
            cb = sizeof(DWORD);
            if (RegGetValueW(hKey, nullptr, L"LastSuccessSlot", RRF_RT_REG_DWORD, nullptr, &dwVal, &cb) == ERROR_SUCCESS)
            {
                st.lastSuccessSlot = (dwVal == 2) ? 2u : ((dwVal == 1) ? 1u : 0u);
            }
            RegCloseKey(hKey);
        }

        // Reboot detection via volatile registry key
        bool bootKeyPresent = DoesBootSessionVolatileKeyExist();
        if (!bootKeyPresent)
        {
            if ((st.failCount > 0 || st.pendingBackoff) && !st.lockedOut)
            {
                st.lockedOut = true;
                st.pendingBackoff = false;
                st.nextAllowedFileTime = 0;
                SaveLockoutState(st);
                DualLoginAudit::WriteAuditEvent(L"PIN_LOCKED_AFTER_REBOOT", L"ALL", st.failCount, true, 0);
            }
            EnsureBootSessionVolatileKey();
        }

        return st;
    }

    inline LockoutState RecordFailedAttempt(_Out_ DWORD *pdwBackoffSec)
    {
        LockoutState st = LoadAndEnforceLockoutState();
        EnsureBootSessionVolatileKey();

        if (st.failCount < kMaxFailCount)
        {
            st.failCount++;
        }

        DWORD backoffSec = 0;
        if (st.failCount >= kMaxFailCount)
        {
            st.lockedOut = true;
            st.pendingBackoff = false;
            st.nextAllowedFileTime = 0;
            SaveLockoutState(st);
            DualLoginAudit::WriteAuditEvent(L"PIN_LOCKED_MAX_FAILS", L"ALL", st.failCount, true, 0);
        }
        else
        {
            backoffSec = kBackoffSchedule[st.failCount - 1];
            st.pendingBackoff = true;
            st.nextAllowedFileTime = GetCurrentUtcFileTime() + static_cast<ULONGLONG>(backoffSec) * 10000000ULL;
            SaveLockoutState(st);
            DualLoginAudit::WriteAuditEvent(L"AUTH_FAILED_BACKOFF", L"ALL", st.failCount, false, backoffSec);
        }

        if (pdwBackoffSec != nullptr)
        {
            *pdwBackoffSec = backoffSec;
        }
        return st;
    }

    inline void ResetLockoutState(_In_ PCWSTR slotLabel, _In_ PCWSTR auditReason)
    {
        LockoutState prev = LoadAndEnforceLockoutState();
        LockoutState clean = {};
        clean.lastSuccessSlot = prev.lastSuccessSlot;
        SaveLockoutState(clean);
        EnsureBootSessionVolatileKey();

        if (prev.failCount > 0 || prev.lockedOut || prev.pendingBackoff)
        {
            DualLoginAudit::WriteAuditEvent(auditReason, slotLabel, 0, false, 0);
        }
    }

    // ---- CNG AES-256-GCM + PBKDF2 helpers ----

    inline HRESULT DeriveKeyPbkdf2Sha256(
        _In_reads_bytes_(cbPassword) const BYTE *pbPassword,
        ULONG cbPassword,
        _In_reads_bytes_(cbSalt) const BYTE *pbSalt,
        ULONG cbSalt,
        ULONGLONG iterations,
        _Out_writes_bytes_(32) BYTE outKey[32])
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        NTSTATUS status = BCryptOpenAlgorithmProvider(
            &hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (status < 0)
        {
            return HRESULT_FROM_NT(status);
        }

        status = BCryptDeriveKeyPBKDF2(
            hAlg,
            const_cast<PUCHAR>(pbPassword),
            cbPassword,
            const_cast<PUCHAR>(pbSalt),
            cbSalt,
            iterations,
            outKey,
            32,
            0);

        BCryptCloseAlgorithmProvider(hAlg, 0);
        return (status < 0) ? HRESULT_FROM_NT(status) : S_OK;
    }

    inline HRESULT AesGcmEncrypt(
        _In_reads_bytes_(32) const BYTE key[32],
        _In_reads_bytes_(12) const BYTE nonce[12],
        _In_reads_bytes_(cbPlain) const BYTE *pbPlain,
        ULONG cbPlain,
        std::vector<BYTE> &outCipher,
        _Out_writes_bytes_(16) BYTE outTag[16])
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
        if (status < 0)
        {
            return HRESULT_FROM_NT(status);
        }

        HRESULT hr = S_OK;
        status = BCryptSetProperty(
            hAlg,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<PWSTR>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)),
            0);
        if (status < 0)
        {
            hr = HRESULT_FROM_NT(status);
        }

        if (SUCCEEDED(hr))
        {
            status = BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, const_cast<PUCHAR>(key), 32, 0);
            if (status < 0)
            {
                hr = HRESULT_FROM_NT(status);
            }
        }

        if (SUCCEEDED(hr))
        {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
            BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
            authInfo.pbNonce = const_cast<PUCHAR>(nonce);
            authInfo.cbNonce = 12;
            authInfo.pbTag   = outTag;
            authInfo.cbTag   = 16;

            outCipher.resize(cbPlain);
            ULONG cbResult = 0;
            status = BCryptEncrypt(
                hKey,
                const_cast<PUCHAR>(pbPlain),
                cbPlain,
                &authInfo,
                nullptr, 0,
                outCipher.empty() ? nullptr : outCipher.data(),
                cbPlain,
                &cbResult,
                0);
            if (status < 0)
            {
                hr = HRESULT_FROM_NT(status);
            }
            else
            {
                outCipher.resize(cbResult);
            }
        }

        if (hKey != nullptr) BCryptDestroyKey(hKey);
        if (hAlg != nullptr) BCryptCloseAlgorithmProvider(hAlg, 0);
        return hr;
    }

    inline HRESULT AesGcmDecrypt(
        _In_reads_bytes_(32) const BYTE key[32],
        _In_reads_bytes_(12) const BYTE nonce[12],
        _In_reads_bytes_(16) const BYTE tag[16],
        _In_reads_bytes_(cbCipher) const BYTE *pbCipher,
        ULONG cbCipher,
        std::vector<BYTE> &outPlain)
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
        if (status < 0)
        {
            return HRESULT_FROM_NT(status);
        }

        HRESULT hr = S_OK;
        status = BCryptSetProperty(
            hAlg,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<PWSTR>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)),
            0);
        if (status < 0)
        {
            hr = HRESULT_FROM_NT(status);
        }

        if (SUCCEEDED(hr))
        {
            status = BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, const_cast<PUCHAR>(key), 32, 0);
            if (status < 0)
            {
                hr = HRESULT_FROM_NT(status);
            }
        }

        if (SUCCEEDED(hr))
        {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
            BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
            authInfo.pbNonce = const_cast<PUCHAR>(nonce);
            authInfo.cbNonce = 12;
            authInfo.pbTag   = const_cast<PUCHAR>(tag);
            authInfo.cbTag   = 16;

            outPlain.resize(cbCipher);
            ULONG cbResult = 0;
            status = BCryptDecrypt(
                hKey,
                const_cast<PUCHAR>(pbCipher),
                cbCipher,
                &authInfo,
                nullptr, 0,
                outPlain.empty() ? nullptr : outPlain.data(),
                cbCipher,
                &cbResult,
                0);
            if (status < 0)
            {
                if (!outPlain.empty())
                {
                    SecureZeroMemory(outPlain.data(), outPlain.size());
                    outPlain.clear();
                }
                hr = HRESULT_FROM_NT(status);
            }
            else
            {
                outPlain.resize(cbResult);
            }
        }

        if (hKey != nullptr) BCryptDestroyKey(hKey);
        if (hAlg != nullptr) BCryptCloseAlgorithmProvider(hAlg, 0);
        return hr;
    }

    // ---- TPM (MS_PLATFORM_CRYPTO_PROVIDER) RSA-OAEP Key Wrap Helpers ----

    inline HRESULT TpmEnsureAndWrapKey(
        _In_reads_bytes_(32) const BYTE wrapKey[32],
        std::vector<BYTE> &outEncryptedWrapKey)
    {
        NCRYPT_PROV_HANDLE hProv = 0;
        NCRYPT_KEY_HANDLE hKey = 0;

        SECURITY_STATUS ss = NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0);
        if (ss != ERROR_SUCCESS)
        {
            return HRESULT_FROM_NT(ss);
        }

        ss = NCryptOpenKey(hProv, &hKey, kTpmKeyName, 0, NCRYPT_MACHINE_KEY_FLAG);
        if (ss != ERROR_SUCCESS)
        {
            ss = NCryptCreatePersistedKey(
                hProv, &hKey, BCRYPT_RSA_ALGORITHM, kTpmKeyName, 0,
                NCRYPT_MACHINE_KEY_FLAG | NCRYPT_OVERWRITE_KEY_FLAG);
            if (ss == ERROR_SUCCESS)
            {
                DWORD keyLen = 2048;
                NCryptSetProperty(hKey, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&keyLen), sizeof(keyLen), 0);

                DWORD keyUsage = NCRYPT_ALLOW_DECRYPT_FLAG;
                NCryptSetProperty(hKey, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&keyUsage), sizeof(keyUsage), 0);

                PSECURITY_DESCRIPTOR pSD = nullptr;
                ULONG cbSD = 0;
                if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        kStrictSddl, SDDL_REVISION_1, &pSD, &cbSD))
                {
                    NCryptSetProperty(
                        hKey,
                        NCRYPT_SECURITY_DESCR_PROPERTY,
                        static_cast<PBYTE>(pSD),
                        cbSD,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION);
                    LocalFree(pSD);
                }

                ss = NCryptFinalizeKey(hKey, 0);
            }
        }

        HRESULT hr = S_OK;
        if (ss != ERROR_SUCCESS)
        {
            hr = HRESULT_FROM_NT(ss);
        }

        if (SUCCEEDED(hr))
        {
            BCRYPT_OAEP_PADDING_INFO oaep = {};
            oaep.pszAlgId = BCRYPT_SHA256_ALGORITHM;

            DWORD cbEnc = 0;
            ss = NCryptEncrypt(
                hKey,
                const_cast<PBYTE>(wrapKey),
                32,
                &oaep,
                nullptr, 0,
                &cbEnc,
                NCRYPT_PAD_OAEP_FLAG);

            if (ss == ERROR_SUCCESS && cbEnc > 0)
            {
                outEncryptedWrapKey.resize(cbEnc);
                ss = NCryptEncrypt(
                    hKey,
                    const_cast<PBYTE>(wrapKey),
                    32,
                    &oaep,
                    outEncryptedWrapKey.data(),
                    cbEnc,
                    &cbEnc,
                    NCRYPT_PAD_OAEP_FLAG);
                if (ss == ERROR_SUCCESS)
                {
                    outEncryptedWrapKey.resize(cbEnc);
                }
                else
                {
                    outEncryptedWrapKey.clear();
                    hr = HRESULT_FROM_NT(ss);
                }
            }
            else
            {
                hr = HRESULT_FROM_NT(ss);
            }
        }

        if (hKey != 0)  NCryptFreeObject(hKey);
        if (hProv != 0) NCryptFreeObject(hProv);
        return hr;
    }

    inline HRESULT TpmUnwrapKey(
        _In_reads_bytes_(cbEnc) const BYTE *pbEnc,
        DWORD cbEnc,
        _Out_writes_bytes_(32) BYTE outWrapKey[32])
    {
        NCRYPT_PROV_HANDLE hProv = 0;
        NCRYPT_KEY_HANDLE hKey = 0;

        SECURITY_STATUS ss = NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0);
        if (ss != ERROR_SUCCESS)
        {
            return HRESULT_FROM_NT(ss);
        }

        ss = NCryptOpenKey(hProv, &hKey, kTpmKeyName, 0, NCRYPT_MACHINE_KEY_FLAG);
        HRESULT hr = (ss == ERROR_SUCCESS) ? S_OK : HRESULT_FROM_NT(ss);

        if (SUCCEEDED(hr))
        {
            BCRYPT_OAEP_PADDING_INFO oaep = {};
            oaep.pszAlgId = BCRYPT_SHA256_ALGORITHM;

            BYTE decBuf[64] = {};
            DWORD cbDec = 0;
            ss = NCryptDecrypt(
                hKey,
                const_cast<PBYTE>(pbEnc),
                cbEnc,
                &oaep,
                decBuf,
                sizeof(decBuf),
                &cbDec,
                NCRYPT_PAD_OAEP_FLAG);

            if (ss == ERROR_SUCCESS && cbDec == 32)
            {
                CopyMemory(outWrapKey, decBuf, 32);
            }
            else
            {
                hr = (ss != ERROR_SUCCESS) ? HRESULT_FROM_NT(ss) : E_UNEXPECTED;
            }
            SecureZeroMemory(decBuf, sizeof(decBuf));
        }

        if (hKey != 0)  NCryptFreeObject(hKey);
        if (hProv != 0) NCryptFreeObject(hProv);
        return hr;
    }

    // ---- Protect & Save a Slot (called by DualLoginPinTool.exe) ----

    inline HRESULT ProtectAndStoreSlot(
        int slotIndex, // 1 or 2
        _In_ PCWSTR domain,
        _In_ PCWSTR username,
        _In_ PCWSTR realPassword,
        _In_ PCWSTR pin,
        DWORD iterations,
        _Out_ bool *pfUsedTpm)
    {
        if (pfUsedTpm != nullptr) *pfUsedTpm = false;
        if ((slotIndex != 1 && slotIndex != 2) || !domain || !username || !realPassword || !pin)
        {
            return E_INVALIDARG;
        }
        size_t cchPin = wcslen(pin);
        size_t cchReal = wcslen(realPassword);
        if (cchPin == 0 || cchReal == 0)
        {
            return E_INVALIDARG;
        }
        if (iterations < 100000) iterations = 100000;
        if (iterations > 300000) iterations = 300000;

        // 1. Build Inner Packet (PBKDF2(PIN, salt) -> AES-256-GCM(realPassword))
        PinInnerHeader innerHdr = {};
        innerHdr.magic = kInnerMagic;
        innerHdr.iterations = iterations;

        if (BCryptGenRandom(nullptr, innerHdr.salt, sizeof(innerHdr.salt), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
            BCryptGenRandom(nullptr, innerHdr.nonce, sizeof(innerHdr.nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            return E_FAIL;
        }

        BYTE pinKey[32] = {};
        HRESULT hr = DeriveKeyPbkdf2Sha256(
            reinterpret_cast<const BYTE *>(pin),
            static_cast<ULONG>(cchPin * sizeof(wchar_t)),
            innerHdr.salt,
            sizeof(innerHdr.salt),
            iterations,
            pinKey);

        std::vector<BYTE> innerCipher;
        if (SUCCEEDED(hr))
        {
            hr = AesGcmEncrypt(
                pinKey,
                innerHdr.nonce,
                reinterpret_cast<const BYTE *>(realPassword),
                static_cast<ULONG>(cchReal * sizeof(wchar_t)),
                innerCipher,
                innerHdr.tag);
        }
        SecureZeroMemory(pinKey, sizeof(pinKey));
        if (FAILED(hr))
        {
            return hr;
        }

        innerHdr.ciphertextLen = static_cast<DWORD>(innerCipher.size());
        std::vector<BYTE> innerPacket(sizeof(PinInnerHeader) + innerCipher.size());
        CopyMemory(innerPacket.data(), &innerHdr, sizeof(PinInnerHeader));
        CopyMemory(innerPacket.data() + sizeof(PinInnerHeader), innerCipher.data(), innerCipher.size());

        // 2. Build Middle Packet (TPM RSA-OAEP wrap if available, else explicit DPAPI-only fallback)
        PinOuterHeader outerHdr = {};
        outerHdr.magic = kOuterMagic;
        std::vector<BYTE> wrappedKey;
        std::vector<BYTE> outerPayload;

        BYTE tpmWrapKey[32] = {};
        bool usedTpm = false;
        if (BCryptGenRandom(nullptr, tpmWrapKey, sizeof(tpmWrapKey), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 &&
            BCryptGenRandom(nullptr, outerHdr.nonce, sizeof(outerHdr.nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 &&
            SUCCEEDED(TpmEnsureAndWrapKey(tpmWrapKey, wrappedKey)))
        {
            if (SUCCEEDED(AesGcmEncrypt(
                    tpmWrapKey,
                    outerHdr.nonce,
                    innerPacket.data(),
                    static_cast<ULONG>(innerPacket.size()),
                    outerPayload,
                    outerHdr.tag)))
            {
                usedTpm = true;
            }
        }
        SecureZeroMemory(tpmWrapKey, sizeof(tpmWrapKey));

        if (usedTpm)
        {
            outerHdr.useTpm = 1;
            outerHdr.wrappedKeyLen = static_cast<DWORD>(wrappedKey.size());
            outerHdr.payloadLen = static_cast<DWORD>(outerPayload.size());
        }
        else
        {
            outerHdr.useTpm = 0;
            outerHdr.wrappedKeyLen = 0;
            ZeroMemory(outerHdr.nonce, sizeof(outerHdr.nonce));
            ZeroMemory(outerHdr.tag, sizeof(outerHdr.tag));
            wrappedKey.clear();
            outerPayload = innerPacket;
            outerHdr.payloadLen = static_cast<DWORD>(outerPayload.size());
        }

        std::vector<BYTE> preDpapi(sizeof(PinOuterHeader) + wrappedKey.size() + outerPayload.size());
        BYTE *pCursor = preDpapi.data();
        CopyMemory(pCursor, &outerHdr, sizeof(PinOuterHeader));
        pCursor += sizeof(PinOuterHeader);
        if (!wrappedKey.empty())
        {
            CopyMemory(pCursor, wrappedKey.data(), wrappedKey.size());
            pCursor += wrappedKey.size();
        }
        CopyMemory(pCursor, outerPayload.data(), outerPayload.size());

        // 3. Wrap with DPAPI Machine Scope (CRYPTPROTECT_LOCAL_MACHINE)
        DATA_BLOB inBlob = {};
        inBlob.pbData = preDpapi.data();
        inBlob.cbData = static_cast<DWORD>(preDpapi.size());
        DATA_BLOB outBlob = {};

        if (!CryptProtectData(
                &inBlob,
                L"DualLoginCP_PinSlot",
                nullptr,
                nullptr,
                nullptr,
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &outBlob))
        {
            SecureZeroMemory(preDpapi.data(), preDpapi.size());
            return HRESULT_FROM_WIN32(GetLastError());
        }
        SecureZeroMemory(preDpapi.data(), preDpapi.size());

        // 4. Compute real password SHA-256 hash (UTF-16LE) for full-password fallback verification
        BYTE realPwdHash[32] = {};
        hr = ComputeSha256Utf16Le(realPassword, realPwdHash);
        if (FAILED(hr))
        {
            LocalFree(outBlob.pbData);
            return hr;
        }

        // 5. Write to HKLM\SOFTWARE\DualLoginCP\SlotN with strict ACL
        HKEY hRoot = nullptr;
        LONG rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, kRegRoot, 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hRoot, nullptr);
        if (rc != ERROR_SUCCESS)
        {
            LocalFree(outBlob.pbData);
            return HRESULT_FROM_WIN32(rc);
        }
        RegCloseKey(hRoot);
        ApplyStrictRegistryAcl(kRegRoot);

        PCWSTR slotSubKey = (slotIndex == 1) ? kRegSlot1 : kRegSlot2;
        HKEY hSlot = nullptr;
        rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, slotSubKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hSlot, nullptr);
        if (rc != ERROR_SUCCESS)
        {
            LocalFree(outBlob.pbData);
            return HRESULT_FROM_WIN32(rc);
        }

        DWORD dwEnabled = 1;
        DWORD dwPinLen  = static_cast<DWORD>(cchPin);
        DWORD dwUseTpm  = usedTpm ? 1u : 0u;
        DWORD dwResync  = 0;

        RegSetValueExW(hSlot, L"Enabled", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwEnabled), sizeof(dwEnabled));
        RegSetValueExW(hSlot, L"PinLength", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwPinLen), sizeof(dwPinLen));
        RegSetValueExW(hSlot, L"UseTpm", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwUseTpm), sizeof(dwUseTpm));
        RegSetValueExW(hSlot, L"PinNeedsResync", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwResync), sizeof(dwResync));
        RegSetValueExW(hSlot, L"Domain", 0, REG_SZ, reinterpret_cast<const BYTE *>(domain),
            static_cast<DWORD>((wcslen(domain) + 1) * sizeof(wchar_t)));
        RegSetValueExW(hSlot, L"Username", 0, REG_SZ, reinterpret_cast<const BYTE *>(username),
            static_cast<DWORD>((wcslen(username) + 1) * sizeof(wchar_t)));
        RegSetValueExW(hSlot, L"PasswordHash", 0, REG_BINARY, realPwdHash, sizeof(realPwdHash));
        RegSetValueExW(hSlot, L"ProtectedBlob", 0, REG_BINARY, outBlob.pbData, outBlob.cbData);

        RegCloseKey(hSlot);
        LocalFree(outBlob.pbData);

        ApplyStrictRegistryAcl(slotSubKey);

        // Ensure State key exists with clean initial state and strict ACL
        LockoutState cleanState = {};
        SaveLockoutState(cleanState);
        ApplyStrictRegistryAcl(kRegState);
        EnsureBootSessionVolatileKey();

        if (pfUsedTpm != nullptr) *pfUsedTpm = usedTpm;
        DualLoginAudit::WriteAuditEvent(
            usedTpm ? L"CONFIG_SLOT_SAVED_TPM_DPAPI" : L"CONFIG_SLOT_SAVED_DPAPI_FALLBACK",
            (slotIndex == 1) ? L"Slot1" : L"Slot2",
            0, false, 0);

        return S_OK;
    }

    // ---- Read Slot Metadata & Attempt Decryption (called by DualLoginCP.dll) ----

    inline bool LoadSlotMetadata(int slotIndex, _Out_ SlotMetadata &meta)
    {
        meta = {};
        PCWSTR slotSubKey = (slotIndex == 1) ? kRegSlot1 : kRegSlot2;
        HKEY hSlot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, slotSubKey, 0, KEY_READ | KEY_WOW64_64KEY, &hSlot) != ERROR_SUCCESS)
        {
            return false;
        }

        DWORD dwEnabled = 0;
        DWORD cb = sizeof(dwEnabled);
        if (RegGetValueW(hSlot, nullptr, L"Enabled", RRF_RT_REG_DWORD, nullptr, &dwEnabled, &cb) != ERROR_SUCCESS || dwEnabled == 0)
        {
            RegCloseKey(hSlot);
            return false;
        }

        cb = sizeof(meta.pinLength);
        RegGetValueW(hSlot, nullptr, L"PinLength", RRF_RT_REG_DWORD, nullptr, &meta.pinLength, &cb);

        DWORD dwUseTpm = 0;
        cb = sizeof(dwUseTpm);
        if (RegGetValueW(hSlot, nullptr, L"UseTpm", RRF_RT_REG_DWORD, nullptr, &dwUseTpm, &cb) == ERROR_SUCCESS)
        {
            meta.useTpm = (dwUseTpm != 0);
        }

        DWORD dwResync = 0;
        cb = sizeof(dwResync);
        if (RegGetValueW(hSlot, nullptr, L"PinNeedsResync", RRF_RT_REG_DWORD, nullptr, &dwResync, &cb) == ERROR_SUCCESS)
        {
            meta.pinNeedsResync = (dwResync != 0);
        }

        wchar_t szBuf[256] = {};
        cb = sizeof(szBuf);
        if (RegGetValueW(hSlot, nullptr, L"Domain", RRF_RT_REG_SZ, nullptr, szBuf, &cb) == ERROR_SUCCESS)
        {
            meta.domain = szBuf;
        }

        cb = sizeof(szBuf);
        if (RegGetValueW(hSlot, nullptr, L"Username", RRF_RT_REG_SZ, nullptr, szBuf, &cb) == ERROR_SUCCESS)
        {
            meta.username = szBuf;
        }

        cb = sizeof(meta.passwordHash);
        if (RegGetValueW(hSlot, nullptr, L"PasswordHash", RRF_RT_REG_BINARY, nullptr, meta.passwordHash, &cb) == ERROR_SUCCESS && cb == 32)
        {
            meta.hasPasswordHash = true;
        }

        RegCloseKey(hSlot);
        meta.configured = (!meta.domain.empty() && !meta.username.empty() && (meta.pinLength > 0 || meta.hasPasswordHash));
        return meta.configured;
    }

    inline bool HasAnyValidConfiguredSlot()
    {
        SlotMetadata m1, m2;
        return LoadSlotMetadata(1, m1) || LoadSlotMetadata(2, m2);
    }

    inline HRESULT MarkSlotPinNeedsResync(int slotIndex)
    {
        if (slotIndex != 1 && slotIndex != 2)
        {
            return E_INVALIDARG;
        }
        PCWSTR slotSubKey = (slotIndex == 1) ? kRegSlot1 : kRegSlot2;
        HKEY hSlot = nullptr;
        LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, slotSubKey, 0, KEY_WRITE | KEY_WOW64_64KEY, &hSlot);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }
        DWORD dwResync = 1;
        RegSetValueExW(hSlot, L"PinNeedsResync", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwResync), sizeof(dwResync));
        RegCloseKey(hSlot);
        return S_OK;
    }

    // Updates PasswordHash in Registry after password auto-sync succeeds and flags PinNeedsResync = 1.
    inline HRESULT UpdateSlotPasswordHashAndMarkResync(
        int slotIndex,
        _In_ PCWSTR domain,
        _In_ PCWSTR username,
        _In_reads_bytes_(32) const BYTE newPasswordHash[32])
    {
        if ((slotIndex != 1 && slotIndex != 2) || !domain || !username || !newPasswordHash)
        {
            return E_INVALIDARG;
        }

        HKEY hRoot = nullptr;
        LONG rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, kRegRoot, 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hRoot, nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }
        RegCloseKey(hRoot);
        ApplyStrictRegistryAcl(kRegRoot);

        PCWSTR slotSubKey = (slotIndex == 1) ? kRegSlot1 : kRegSlot2;
        HKEY hSlot = nullptr;
        rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, slotSubKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hSlot, nullptr);
        if (rc != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(rc);
        }

        DWORD dwEnabled = 1;
        DWORD dwResync  = 1;
        RegSetValueExW(hSlot, L"Enabled", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwEnabled), sizeof(dwEnabled));
        RegSetValueExW(hSlot, L"PinNeedsResync", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&dwResync), sizeof(dwResync));
        RegSetValueExW(hSlot, L"Domain", 0, REG_SZ, reinterpret_cast<const BYTE *>(domain),
            static_cast<DWORD>((wcslen(domain) + 1) * sizeof(wchar_t)));
        RegSetValueExW(hSlot, L"Username", 0, REG_SZ, reinterpret_cast<const BYTE *>(username),
            static_cast<DWORD>((wcslen(username) + 1) * sizeof(wchar_t)));
        RegSetValueExW(hSlot, L"PasswordHash", 0, REG_BINARY, newPasswordHash, 32);

        RegCloseKey(hSlot);
        ApplyStrictRegistryAcl(slotSubKey);
        return S_OK;
    }

    inline bool TryDecryptSlotWithPin(
        int slotIndex,
        _In_ PCWSTR candidatePin,
        _Out_ std::wstring &outDomain,
        _Out_ std::wstring &outUsername,
        _Out_ SecureWString &outRealPassword,
        bool ignoreResyncFlag = false)
    {
        outDomain.clear();
        outUsername.clear();
        outRealPassword.Clear();

        if (candidatePin == nullptr)
        {
            return false;
        }

        SlotMetadata meta;
        if (!LoadSlotMetadata(slotIndex, meta) || meta.pinLength == 0 || (!ignoreResyncFlag && meta.pinNeedsResync))
        {
            return false;
        }

        size_t cchPin = wcslen(candidatePin);
        if (cchPin != meta.pinLength)
        {
            return false;
        }

        PCWSTR slotSubKey = (slotIndex == 1) ? kRegSlot1 : kRegSlot2;
        HKEY hSlot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, slotSubKey, 0, KEY_READ | KEY_WOW64_64KEY, &hSlot) != ERROR_SUCCESS)
        {
            return false;
        }

        DWORD cbBlob = 0;
        LONG rc = RegGetValueW(hSlot, nullptr, L"ProtectedBlob", RRF_RT_REG_BINARY, nullptr, nullptr, &cbBlob);
        if (rc != ERROR_SUCCESS || cbBlob < sizeof(PinOuterHeader))
        {
            RegCloseKey(hSlot);
            return false;
        }

        std::vector<BYTE> protectedBlob(cbBlob);
        rc = RegGetValueW(hSlot, nullptr, L"ProtectedBlob", RRF_RT_REG_BINARY, nullptr, protectedBlob.data(), &cbBlob);
        RegCloseKey(hSlot);
        if (rc != ERROR_SUCCESS)
        {
            return false;
        }

        // 1. Unwrap DPAPI Machine layer
        DATA_BLOB inBlob = {};
        inBlob.pbData = protectedBlob.data();
        inBlob.cbData = cbBlob;
        DATA_BLOB dpapiPlain = {};

        if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &dpapiPlain))
        {
            return false;
        }

        bool matched = false;
        if (dpapiPlain.cbData >= sizeof(PinOuterHeader))
        {
            PinOuterHeader outerHdr = {};
            CopyMemory(&outerHdr, dpapiPlain.pbData, sizeof(PinOuterHeader));

            if (outerHdr.magic == kOuterMagic &&
                static_cast<size_t>(sizeof(PinOuterHeader)) + outerHdr.wrappedKeyLen + outerHdr.payloadLen == dpapiPlain.cbData)
            {
                const BYTE *pWrappedKey = dpapiPlain.pbData + sizeof(PinOuterHeader);
                const BYTE *pPayload    = pWrappedKey + outerHdr.wrappedKeyLen;

                std::vector<BYTE> innerPacket;
                bool middleOk = false;

                if (outerHdr.useTpm != 0)
                {
                    BYTE tpmWrapKey[32] = {};
                    if (SUCCEEDED(TpmUnwrapKey(pWrappedKey, outerHdr.wrappedKeyLen, tpmWrapKey)))
                    {
                        if (SUCCEEDED(AesGcmDecrypt(
                                tpmWrapKey,
                                outerHdr.nonce,
                                outerHdr.tag,
                                pPayload,
                                outerHdr.payloadLen,
                                innerPacket)))
                        {
                            middleOk = true;
                        }
                    }
                    SecureZeroMemory(tpmWrapKey, sizeof(tpmWrapKey));
                }
                else
                {
                    innerPacket.assign(pPayload, pPayload + outerHdr.payloadLen);
                    middleOk = true;
                }

                if (middleOk && innerPacket.size() >= sizeof(PinInnerHeader))
                {
                    PinInnerHeader innerHdr = {};
                    CopyMemory(&innerHdr, innerPacket.data(), sizeof(PinInnerHeader));

                    if (innerHdr.magic == kInnerMagic &&
                        innerHdr.iterations >= 100000 &&
                        sizeof(PinInnerHeader) + innerHdr.ciphertextLen == innerPacket.size())
                    {
                        BYTE pinKey[32] = {};
                        if (SUCCEEDED(DeriveKeyPbkdf2Sha256(
                                reinterpret_cast<const BYTE *>(candidatePin),
                                static_cast<ULONG>(cchPin * sizeof(wchar_t)),
                                innerHdr.salt,
                                sizeof(innerHdr.salt),
                                innerHdr.iterations,
                                pinKey)))
                        {
                            std::vector<BYTE> realBytes;
                            if (SUCCEEDED(AesGcmDecrypt(
                                    pinKey,
                                    innerHdr.nonce,
                                    innerHdr.tag,
                                    innerPacket.data() + sizeof(PinInnerHeader),
                                    innerHdr.ciphertextLen,
                                    realBytes)))
                            {
                                if (!realBytes.empty() && (realBytes.size() % sizeof(wchar_t) == 0))
                                {
                                    outRealPassword.value.assign(
                                        reinterpret_cast<const wchar_t *>(realBytes.data()),
                                        realBytes.size() / sizeof(wchar_t));
                                    outDomain = meta.domain;
                                    outUsername = meta.username;
                                    matched = true;
                                }
                            }
                            if (!realBytes.empty())
                            {
                                SecureZeroMemory(realBytes.data(), realBytes.size());
                            }
                        }
                        SecureZeroMemory(pinKey, sizeof(pinKey));
                    }
                }

                if (!innerPacket.empty())
                {
                    SecureZeroMemory(innerPacket.data(), innerPacket.size());
                }
            }
        }

        if (dpapiPlain.pbData != nullptr)
        {
            SecureZeroMemory(dpapiPlain.pbData, dpapiPlain.cbData);
            LocalFree(dpapiPlain.pbData);
        }

        return matched;
    }

    // Checks both Slot1 and Slot2 for a Quick PIN match.
    // Returns 1 or 2 on match, 0 if no match.
    inline int TryMatchAnySlotPin(
        _In_ PCWSTR candidatePin,
        _Out_ std::wstring &outDomain,
        _Out_ std::wstring &outUsername,
        _Out_ SecureWString &outRealPassword)
    {
        if (TryDecryptSlotWithPin(1, candidatePin, outDomain, outUsername, outRealPassword))
        {
            return 1;
        }
        if (TryDecryptSlotWithPin(2, candidatePin, outDomain, outUsername, outRealPassword))
        {
            return 2;
        }
        return 0;
    }

    // Checks if a full-password SHA-256 hash matches either Registry-configured slot.
    // Returns 1 or 2 on match, 0 if no match.
    inline int TryMatchAnySlotFullPasswordHash(
        _In_reads_bytes_(32) const BYTE inputHash[32],
        _Out_ std::wstring &outDomain,
        _Out_ std::wstring &outUsername)
    {
        outDomain.clear();
        outUsername.clear();

        for (int slot = 1; slot <= 2; ++slot)
        {
            SlotMetadata meta;
            if (LoadSlotMetadata(slot, meta) && meta.hasPasswordHash)
            {
                if (ConstantTimeHashEqual(inputHash, meta.passwordHash))
                {
                    outDomain = meta.domain;
                    outUsername = meta.username;
                    return slot;
                }
            }
        }
        return 0;
    }
}
