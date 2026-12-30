//
// DualLoginPinTool.exe - Secure configuration, credential update & diagnostic CLI
// Reads secrets strictly over UTF-8 stdin (never command-line arguments), encrypts with
// PBKDF2-HMAC-SHA256 + AES-256-GCM + TPM (MS_PLATFORM_CRYPTO_PROVIDER) + DPAPI,
// and stores under HKLM\SOFTWARE\DualLoginCP with SYSTEM+Administrators-only ACL.
//

#include <windows.h>
#include <stdio.h>
#include <iostream>
#include <string>
#include <vector>

#include "PinVault.h"

static bool ReadUtf8LineFromStdin(PinVault::SecureWString &out)
{
    out.Clear();
    std::string raw;
    if (!std::getline(std::cin, raw))
    {
        return false;
    }
    if (!raw.empty() && raw.back() == '\r')
    {
        raw.pop_back();
    }
    // Strip UTF-8 BOM if present on first line
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEF &&
        static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF)
    {
        raw.erase(0, 3);
    }

    if (!raw.empty())
    {
        int cch = MultiByteToWideChar(CP_UTF8, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
        if (cch > 0)
        {
            out.value.resize(static_cast<size_t>(cch));
            MultiByteToWideChar(CP_UTF8, 0, raw.data(), static_cast<int>(raw.size()), &out.value[0], cch);
        }
        SecureZeroMemory(&raw[0], raw.size());
    }
    return true;
}

static std::wstring EscapeJsonW(const std::wstring &src)
{
    std::wstring out;
    out.reserve(src.size() + 8);
    for (wchar_t ch : src)
    {
        switch (ch)
        {
        case L'\\': out += L"\\\\"; break;
        case L'"':  out += L"\\\""; break;
        case L'\r': out += L"\\r";  break;
        case L'\n': out += L"\\n";  break;
        case L'\t': out += L"\\t";  break;
        default:    out += ch;      break;
        }
    }
    return out;
}

static bool PinConflictsWithOtherSlot(int targetSlot, _In_ PCWSTR candidatePin)
{
    int otherSlot = (targetSlot == 1) ? 2 : 1;
    std::wstring oDom, oUsr;
    PinVault::SecureWString oPwd;

    // 1. Check if candidatePin decrypts the other slot's PIN vault (even if resync flagged)
    if (PinVault::TryDecryptSlotWithPin(otherSlot, candidatePin, oDom, oUsr, oPwd, true))
    {
        oPwd.Clear();
        return true;
    }

    // 2. Check if candidatePin equals the other slot's real password hash
    PinVault::SlotMetadata otherMeta;
    if (PinVault::LoadSlotMetadata(otherSlot, otherMeta) && otherMeta.hasPasswordHash)
    {
        BYTE candHash[32] = {};
        if (SUCCEEDED(ComputeSha256Utf16Le(candidatePin, candHash)))
        {
            bool eq = ConstantTimeHashEqual(candHash, otherMeta.passwordHash);
            SecureZeroMemory(candHash, sizeof(candHash));
            if (eq)
            {
                return true;
            }
        }
    }

    return false;
}

static bool PasswordConflictsWithOtherSlot(int targetSlot, _In_ PCWSTR candidatePassword)
{
    int otherSlot = (targetSlot == 1) ? 2 : 1;
    PinVault::SlotMetadata otherMeta;
    if (PinVault::LoadSlotMetadata(otherSlot, otherMeta) && otherMeta.hasPasswordHash)
    {
        BYTE candHash[32] = {};
        if (SUCCEEDED(ComputeSha256Utf16Le(candidatePassword, candHash)))
        {
            bool eq = ConstantTimeHashEqual(candHash, otherMeta.passwordHash);
            SecureZeroMemory(candHash, sizeof(candHash));
            if (eq)
            {
                return true;
            }
        }
    }
    return false;
}

static int HandleConfigureStdin()
{
    PinVault::SecureWString dom1, usr1, pwd1, pin1;
    PinVault::SecureWString dom2, usr2, pwd2, pin2;
    PinVault::SecureWString iterStr;

    if (!ReadUtf8LineFromStdin(dom1) ||
        !ReadUtf8LineFromStdin(usr1) ||
        !ReadUtf8LineFromStdin(pwd1) ||
        !ReadUtf8LineFromStdin(pin1) ||
        !ReadUtf8LineFromStdin(dom2) ||
        !ReadUtf8LineFromStdin(usr2) ||
        !ReadUtf8LineFromStdin(pwd2) ||
        !ReadUtf8LineFromStdin(pin2))
    {
        fwprintf(stderr, L"[ERROR] Missing required input lines on stdin.\n");
        return 2;
    }

    DWORD iterations = PinVault::kDefaultPbkdf2Iters;
    if (ReadUtf8LineFromStdin(iterStr) && !iterStr.value.empty())
    {
        unsigned long parsed = wcstoul(iterStr.value.c_str(), nullptr, 10);
        if (parsed >= 100000 && parsed <= 300000)
        {
            iterations = static_cast<DWORD>(parsed);
        }
    }

    if (dom1.value.empty() || usr1.value.empty() || pwd1.value.empty() || pin1.value.empty() ||
        dom2.value.empty() || usr2.value.empty() || pwd2.value.empty() || pin2.value.empty())
    {
        fwprintf(stderr, L"[ERROR] Domain, Username, Password, and PIN must all be non-empty.\n");
        return 3;
    }

    if (pin1.value == pin2.value)
    {
        fwprintf(stderr, L"[ERROR] PIN 1 and PIN 2 must be different.\n");
        return 4;
    }

    if (pwd1.value == pwd2.value)
    {
        fwprintf(stderr, L"[ERROR] Real Password 1 and Real Password 2 must be different.\n");
        return 5;
    }

    if (pin1.value == pwd2.value || pin2.value == pwd1.value)
    {
        fwprintf(stderr, L"[ERROR] A PIN cannot match the other account's real password.\n");
        return 6;
    }

    bool tpm1 = false, tpm2 = false;
    HRESULT hr1 = PinVault::ProtectAndStoreSlot(1, dom1.value.c_str(), usr1.value.c_str(), pwd1.value.c_str(), pin1.value.c_str(), iterations, &tpm1);
    if (FAILED(hr1))
    {
        fwprintf(stderr, L"[ERROR] Failed to protect and store Slot 1 (hr=0x%08lX). Run as Administrator.\n", static_cast<unsigned long>(hr1));
        return 10;
    }

    HRESULT hr2 = PinVault::ProtectAndStoreSlot(2, dom2.value.c_str(), usr2.value.c_str(), pwd2.value.c_str(), pin2.value.c_str(), iterations, &tpm2);
    if (FAILED(hr2))
    {
        fwprintf(stderr, L"[ERROR] Failed to protect and store Slot 2 (hr=0x%08lX). Run as Administrator.\n", static_cast<unsigned long>(hr2));
        return 11;
    }

    // Self-test decrypt round-trip (in RAM, wiped immediately)
    std::wstring vDom1, vUsr1, vDom2, vUsr2;
    PinVault::SecureWString vPwd1, vPwd2;
    bool ok1 = PinVault::TryDecryptSlotWithPin(1, pin1.value.c_str(), vDom1, vUsr1, vPwd1) && (vPwd1.value == pwd1.value);
    bool ok2 = PinVault::TryDecryptSlotWithPin(2, pin2.value.c_str(), vDom2, vUsr2, vPwd2) && (vPwd2.value == pwd2.value);
    vPwd1.Clear();
    vPwd2.Clear();

    if (!ok1 || !ok2)
    {
        fwprintf(stderr, L"[ERROR] Round-trip decryption self-test failed (slot1=%d, slot2=%d).\n", ok1 ? 1 : 0, ok2 ? 1 : 0);
        return 12;
    }

    wprintf(L"[OK] Saved encrypted Quick PIN slots to HKLM\\SOFTWARE\\DualLoginCP (ACL: SYSTEM + Administrators).\n");
    wprintf(L"  Slot 1: %s\\%s | PinLen=%zu | PBKDF2=%lu | Layer=%s | SelfTest=PASS\n",
        dom1.value.c_str(), usr1.value.c_str(), pin1.value.size(), iterations,
        tpm1 ? L"TPM+DPAPI+PBKDF2" : L"DPAPI-Fallback+PBKDF2");
    wprintf(L"  Slot 2: %s\\%s | PinLen=%zu | PBKDF2=%lu | Layer=%s | SelfTest=PASS\n",
        dom2.value.c_str(), usr2.value.c_str(), pin2.value.size(), iterations,
        tpm2 ? L"TPM+DPAPI+PBKDF2" : L"DPAPI-Fallback+PBKDF2");
    return 0;
}

// Change Quick PIN ONLY (Windows password unchanged):
// Stdin lines:
//   1: slotIndex ("1" or "2")
//   2: currentPin
//   3: newPin
//   4: iterations (optional, default 150000)
static int HandleChangePinStdin()
{
    PinVault::SecureWString slotStr, currentPin, newPin, iterStr;
    if (!ReadUtf8LineFromStdin(slotStr) ||
        !ReadUtf8LineFromStdin(currentPin) ||
        !ReadUtf8LineFromStdin(newPin))
    {
        fwprintf(stderr, L"[ERROR] Missing required input lines for --change-pin-stdin.\n");
        return 2;
    }

    int slotIndex = (slotStr.value == L"1") ? 1 : ((slotStr.value == L"2") ? 2 : 0);
    if (slotIndex == 0)
    {
        fwprintf(stderr, L"[ERROR] Invalid slot index (must be 1 or 2).\n");
        return 3;
    }

    if (currentPin.value.empty() || newPin.value.empty())
    {
        fwprintf(stderr, L"[ERROR] Current PIN and New PIN must be non-empty.\n");
        return 3;
    }

    DWORD iterations = PinVault::kDefaultPbkdf2Iters;
    if (ReadUtf8LineFromStdin(iterStr) && !iterStr.value.empty())
    {
        unsigned long parsed = wcstoul(iterStr.value.c_str(), nullptr, 10);
        if (parsed >= 100000 && parsed <= 300000)
        {
            iterations = static_cast<DWORD>(parsed);
        }
    }

    // 1. Decrypt existing vault with currentPin to obtain real password in RAM
    std::wstring dom, usr;
    PinVault::SecureWString realPwd;
    if (!PinVault::TryDecryptSlotWithPin(slotIndex, currentPin.value.c_str(), dom, usr, realPwd, false))
    {
        fwprintf(stderr, L"[ERROR] Current PIN is incorrect or Slot%d requires full password resync.\n", slotIndex);
        return 14;
    }

    // 2. Ensure newPin does not collide with the other slot's PIN or password
    if (PinConflictsWithOtherSlot(slotIndex, newPin.value.c_str()))
    {
        realPwd.Clear();
        fwprintf(stderr, L"[ERROR] New PIN conflicts with the other account's PIN or password.\n");
        return 4;
    }

    // 3. Re-encrypt realPwd with newPin using TPM + DPAPI + PBKDF2
    bool usedTpm = false;
    HRESULT hr = PinVault::ProtectAndStoreSlot(
        slotIndex, dom.c_str(), usr.c_str(), realPwd.value.c_str(), newPin.value.c_str(), iterations, &usedTpm);
    if (FAILED(hr))
    {
        realPwd.Clear();
        fwprintf(stderr, L"[ERROR] Failed to re-encrypt Slot%d (hr=0x%08lX).\n", slotIndex, static_cast<unsigned long>(hr));
        return 10;
    }

    // 4. Round-trip self-test, then immediately wipe RAM
    std::wstring vDom, vUsr;
    PinVault::SecureWString vPwd;
    bool ok = PinVault::TryDecryptSlotWithPin(slotIndex, newPin.value.c_str(), vDom, vUsr, vPwd) && (vPwd.value == realPwd.value);
    vPwd.Clear();
    realPwd.Clear();

    if (!ok)
    {
        fwprintf(stderr, L"[ERROR] Round-trip self-test failed after PIN change.\n");
        return 12;
    }

    wprintf(L"[OK] Updated Quick PIN for Slot%d (%s\\%s) | PinLen=%zu | Layer=%s | SelfTest=PASS\n",
        slotIndex, dom.c_str(), usr.c_str(), newPin.value.size(),
        usedTpm ? L"TPM+DPAPI+PBKDF2" : L"DPAPI-Fallback+PBKDF2");
    return 0;
}

// Update Windows Password + PIN for a single slot (Password changed or PinNeedsResync == 1):
// Stdin lines:
//   1: slotIndex ("1" or "2")
//   2: newRealPassword
//   3: newPin (or confirmed old PIN if keeping same PIN)
//   4: iterations (optional, default 150000)
static int HandleUpdateSlotStdin()
{
    PinVault::SecureWString slotStr, newRealPwd, newPin, iterStr;
    if (!ReadUtf8LineFromStdin(slotStr) ||
        !ReadUtf8LineFromStdin(newRealPwd) ||
        !ReadUtf8LineFromStdin(newPin))
    {
        fwprintf(stderr, L"[ERROR] Missing required input lines for --update-slot-stdin.\n");
        return 2;
    }

    int slotIndex = (slotStr.value == L"1") ? 1 : ((slotStr.value == L"2") ? 2 : 0);
    if (slotIndex == 0)
    {
        fwprintf(stderr, L"[ERROR] Invalid slot index (must be 1 or 2).\n");
        return 3;
    }

    if (newRealPwd.value.empty() || newPin.value.empty())
    {
        fwprintf(stderr, L"[ERROR] New Windows Password and PIN must be non-empty.\n");
        return 3;
    }

    DWORD iterations = PinVault::kDefaultPbkdf2Iters;
    if (ReadUtf8LineFromStdin(iterStr) && !iterStr.value.empty())
    {
        unsigned long parsed = wcstoul(iterStr.value.c_str(), nullptr, 10);
        if (parsed >= 100000 && parsed <= 300000)
        {
            iterations = static_cast<DWORD>(parsed);
        }
    }

    PinVault::SlotMetadata meta;
    if (!PinVault::LoadSlotMetadata(slotIndex, meta) || meta.domain.empty() || meta.username.empty())
    {
        fwprintf(stderr, L"[ERROR] Slot%d is not configured yet. Run initial setup (set-pin.ps1) first.\n", slotIndex);
        return 15;
    }

    if (PasswordConflictsWithOtherSlot(slotIndex, newRealPwd.value.c_str()))
    {
        fwprintf(stderr, L"[ERROR] New Windows Password cannot match the other account's password.\n");
        return 5;
    }

    if (PinConflictsWithOtherSlot(slotIndex, newPin.value.c_str()))
    {
        fwprintf(stderr, L"[ERROR] PIN conflicts with the other account's PIN or password.\n");
        return 4;
    }

    bool usedTpm = false;
    HRESULT hr = PinVault::ProtectAndStoreSlot(
        slotIndex, meta.domain.c_str(), meta.username.c_str(),
        newRealPwd.value.c_str(), newPin.value.c_str(), iterations, &usedTpm);
    if (FAILED(hr))
    {
        fwprintf(stderr, L"[ERROR] Failed to update Slot%d (hr=0x%08lX).\n", slotIndex, static_cast<unsigned long>(hr));
        return 10;
    }

    // Round-trip self-test
    std::wstring vDom, vUsr;
    PinVault::SecureWString vPwd;
    bool ok = PinVault::TryDecryptSlotWithPin(slotIndex, newPin.value.c_str(), vDom, vUsr, vPwd) && (vPwd.value == newRealPwd.value);
    vPwd.Clear();

    if (!ok)
    {
        fwprintf(stderr, L"[ERROR] Round-trip self-test failed after slot update.\n");
        return 12;
    }

    wprintf(L"[OK] Updated Password & PIN for Slot%d (%s\\%s) | PinLen=%zu | PinNeedsResync=0 | LockoutReset=YES | Layer=%s\n",
        slotIndex, meta.domain.c_str(), meta.username.c_str(), newPin.value.size(),
        usedTpm ? L"TPM+DPAPI+PBKDF2" : L"DPAPI-Fallback+PBKDF2");
    return 0;
}

static int HandleSetRecoveryMode(_In_ PCWSTR modeStr)
{
    PinVault::RecoveryMode mode = PinVault::RecoveryMode::Hybrid;
    if (!PinVault::TryParseRecoveryMode(modeStr, mode))
    {
        fwprintf(stderr, L"[ERROR] Invalid RecoveryMode '%s'. Expected: Hybrid, SilentFallback, or ContextualRecovery.\n", modeStr);
        return 3;
    }

    HRESULT hr = PinVault::SaveRecoveryMode(mode);
    if (FAILED(hr))
    {
        fwprintf(stderr, L"[ERROR] Failed to save RecoveryMode (hr=0x%08lX). Run as Administrator.\n", static_cast<unsigned long>(hr));
        return 10;
    }

    wprintf(L"[OK] RecoveryMode set to %s (HKLM\\SOFTWARE\\DualLoginCP\\Config\\RecoveryMode).\n",
        PinVault::RecoveryModeToString(mode));
    return 0;
}

static int HandleStatus()
{
    PinVault::SlotMetadata m1, m2;
    bool s1 = PinVault::LoadSlotMetadata(1, m1);
    bool s2 = PinVault::LoadSlotMetadata(2, m2);
    PinVault::LockoutState st = PinVault::LoadAndEnforceLockoutState();
    DWORD rem = PinVault::ComputeRemainingBackoffSeconds(st);
    PinVault::RecoveryMode mode = PinVault::LoadRecoveryMode();

    wprintf(L"RecoveryMode: %s\n", PinVault::RecoveryModeToString(mode));
    wprintf(L"Slot1: configured=%d user=%s\\%s pinLen=%lu useTpm=%d pinNeedsResync=%d%s\n",
        s1 ? 1 : 0, m1.domain.c_str(), m1.username.c_str(), m1.pinLength, m1.useTpm ? 1 : 0,
        m1.pinNeedsResync ? 1 : 0,
        m1.pinNeedsResync ? L" [PinNeedsResync=1: Run update-credentials.ps1]" : L"");
    wprintf(L"Slot2: configured=%d user=%s\\%s pinLen=%lu useTpm=%d pinNeedsResync=%d%s\n",
        s2 ? 1 : 0, m2.domain.c_str(), m2.username.c_str(), m2.pinLength, m2.useTpm ? 1 : 0,
        m2.pinNeedsResync ? 1 : 0,
        m2.pinNeedsResync ? L" [PinNeedsResync=1: Run update-credentials.ps1]" : L"");
    wprintf(L"State: fail_count=%lu locked_out=%d pending_backoff=%d remaining_backoff_sec=%lu last_success_slot=%lu boot_session=%d\n",
        st.failCount, st.lockedOut ? 1 : 0, st.pendingBackoff ? 1 : 0, rem,
        st.lastSuccessSlot,
        PinVault::DoesBootSessionVolatileKeyExist() ? 1 : 0);
    return 0;
}

static int HandleStatusJson()
{
    PinVault::SlotMetadata m1, m2;
    bool s1 = PinVault::LoadSlotMetadata(1, m1);
    bool s2 = PinVault::LoadSlotMetadata(2, m2);
    PinVault::LockoutState st = PinVault::LoadAndEnforceLockoutState();
    DWORD rem = PinVault::ComputeRemainingBackoffSeconds(st);
    PinVault::RecoveryMode mode = PinVault::LoadRecoveryMode();

    wprintf(L"{\"recoveryMode\":\"%s\","
            L"\"slot1\":{\"configured\":%s,\"domain\":\"%s\",\"username\":\"%s\",\"pinLength\":%lu,\"useTpm\":%s,\"pinNeedsResync\":%s},"
            L"\"slot2\":{\"configured\":%s,\"domain\":\"%s\",\"username\":\"%s\",\"pinLength\":%lu,\"useTpm\":%s,\"pinNeedsResync\":%s},"
            L"\"state\":{\"failCount\":%lu,\"lockedOut\":%s,\"remainingBackoffSec\":%lu,\"lastSuccessSlot\":%lu}}\n",
        PinVault::RecoveryModeToString(mode),
        s1 ? L"true" : L"false", EscapeJsonW(m1.domain).c_str(), EscapeJsonW(m1.username).c_str(),
        m1.pinLength, m1.useTpm ? L"true" : L"false", m1.pinNeedsResync ? L"true" : L"false",
        s2 ? L"true" : L"false", EscapeJsonW(m2.domain).c_str(), EscapeJsonW(m2.username).c_str(),
        m2.pinLength, m2.useTpm ? L"true" : L"false", m2.pinNeedsResync ? L"true" : L"false",
        st.failCount, st.lockedOut ? L"true" : L"false", rem, st.lastSuccessSlot);
    return 0;
}

static int HandleVerifyStdin()
{
    PinVault::SecureWString pin1, pin2;
    if (!ReadUtf8LineFromStdin(pin1) || !ReadUtf8LineFromStdin(pin2))
    {
        fwprintf(stderr, L"[ERROR] Missing PIN lines on stdin.\n");
        return 2;
    }

    std::wstring dom1, usr1, dom2, usr2;
    PinVault::SecureWString pwd1, pwd2;
    int s1 = PinVault::TryMatchAnySlotPin(pin1.value.c_str(), dom1, usr1, pwd1);
    int s2 = PinVault::TryMatchAnySlotPin(pin2.value.c_str(), dom2, usr2, pwd2);
    pwd1.Clear();
    pwd2.Clear();

    wprintf(L"VerifyResult: pin1_slot=%d (%s\\%s) | pin2_slot=%d (%s\\%s)\n",
        s1, dom1.c_str(), usr1.c_str(),
        s2, dom2.c_str(), usr2.c_str());

    return (s1 == 1 && s2 == 2) ? 0 : 20;
}

static int HandleResetLockout()
{
    PinVault::ResetLockoutState(L"ALL", L"LOCKOUT_RESET_BY_ADMIN_TOOL");
    wprintf(L"[OK] Lockout state reset.\n");
    return 0;
}

int wmain(int argc, wchar_t *argv[])
{
    if (argc < 2)
    {
        wprintf(L"Usage:\n"
                L"  DualLoginPinTool.exe --configure-stdin\n"
                L"  DualLoginPinTool.exe --change-pin-stdin\n"
                L"  DualLoginPinTool.exe --update-slot-stdin\n"
                L"  DualLoginPinTool.exe --set-recovery-mode <Hybrid|SilentFallback|ContextualRecovery>\n"
                L"  DualLoginPinTool.exe --status\n"
                L"  DualLoginPinTool.exe --status-json\n"
                L"  DualLoginPinTool.exe --verify-stdin\n"
                L"  DualLoginPinTool.exe --reset-lockout\n");
        return 1;
    }

    if (wcscmp(argv[1], L"--configure-stdin") == 0)
    {
        return HandleConfigureStdin();
    }
    if (wcscmp(argv[1], L"--change-pin-stdin") == 0)
    {
        return HandleChangePinStdin();
    }
    if (wcscmp(argv[1], L"--update-slot-stdin") == 0)
    {
        return HandleUpdateSlotStdin();
    }
    if (wcscmp(argv[1], L"--set-recovery-mode") == 0)
    {
        if (argc < 3)
        {
            fwprintf(stderr, L"[ERROR] Missing mode argument for --set-recovery-mode.\n");
            return 1;
        }
        return HandleSetRecoveryMode(argv[2]);
    }
    if (wcscmp(argv[1], L"--status") == 0)
    {
        return HandleStatus();
    }
    if (wcscmp(argv[1], L"--status-json") == 0)
    {
        return HandleStatusJson();
    }
    if (wcscmp(argv[1], L"--verify-stdin") == 0)
    {
        return HandleVerifyStdin();
    }
    if (wcscmp(argv[1], L"--reset-lockout") == 0)
    {
        return HandleResetLockout();
    }

    fwprintf(stderr, L"[ERROR] Unknown argument: %s\n", argv[1]);
    return 1;
}
