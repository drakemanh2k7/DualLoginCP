#pragma once
//
// Optional static fallback configuration template for DualLoginCP.
//
// By default, DualLoginCP reads 100% of account configuration (Domain, Username,
// PasswordHash, and encrypted Quick PIN) from HKLM\SOFTWARE\DualLoginCP\Slot1|Slot2
// so the compiled DLL contains ZERO personal data.
//
// If you prefer compiling static fallback hashes directly into DualLoginCP.dll:
//   1. Copy this file to src\ConfigHashes.h (or run scripts\gen-hash.ps1)
//   2. Build with /p:UseStaticFallback=true (defines DUALLOGIN_USE_STATIC_FALLBACK=1)
//
// NEVER commit src\ConfigHashes.h with your real hashes to a public repository.
//

#include <windows.h>

static constexpr size_t DUAL_LOGIN_HASH_LEN = 32;

// Account 1: use L"." for Local accounts, or L"MicrosoftAccount" for Microsoft Accounts
static constexpr wchar_t DOMAIN_USER_1[] = L".";
static constexpr wchar_t NAME_USER_1[]   = L"User1";
// SHA-256 over UTF-16LE bytes of Account 1 password (replace with scripts\gen-hash.ps1 output)
static constexpr BYTE HASH_USER_1[DUAL_LOGIN_HASH_LEN] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// Account 2: use L"." for Local accounts, or L"MicrosoftAccount" for Microsoft Accounts
static constexpr wchar_t DOMAIN_USER_2[] = L".";
static constexpr wchar_t NAME_USER_2[]   = L"User2";
// SHA-256 over UTF-16LE bytes of Account 2 password (replace with scripts\gen-hash.ps1 output)
static constexpr BYTE HASH_USER_2[DUAL_LOGIN_HASH_LEN] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
