#pragma once

#include <windows.h>
#include <strsafe.h>
#include <sddl.h>
#include <aclapi.h>

namespace DualLoginAudit
{
    static constexpr PCWSTR kAuditDir  = L"C:\\ProgramData\\DualLoginCP";
    static constexpr PCWSTR kAuditFile = L"C:\\ProgramData\\DualLoginCP\\audit.log";
    // Protected DACL: Full Control ONLY for SYSTEM (SY) and BUILTIN\Administrators (BA).
    static constexpr PCWSTR kStrictSddl = L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

    inline void ApplyStrictFileAcl(_In_ PCWSTR path)
    {
        PSECURITY_DESCRIPTOR pSD = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                kStrictSddl, SDDL_REVISION_1, &pSD, nullptr))
        {
            return;
        }

        BOOL bDaclPresent = FALSE;
        BOOL bDaclDefaulted = FALSE;
        PACL pDacl = nullptr;
        if (GetSecurityDescriptorDacl(pSD, &bDaclPresent, &pDacl, &bDaclDefaulted) && bDaclPresent && pDacl != nullptr)
        {
            SetNamedSecurityInfoW(
                const_cast<PWSTR>(path),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr,
                nullptr,
                pDacl,
                nullptr);
        }

        LocalFree(pSD);
    }

    inline void EnsureAuditDirectory()
    {
        DWORD attrs = GetFileAttributesW(kAuditDir);
        if (attrs == INVALID_FILE_ATTRIBUTES)
        {
            PSECURITY_DESCRIPTOR pSD = nullptr;
            SECURITY_ATTRIBUTES sa = {};
            sa.nLength = sizeof(sa);
            sa.bInheritHandle = FALSE;

            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    kStrictSddl, SDDL_REVISION_1, &pSD, nullptr))
            {
                sa.lpSecurityDescriptor = pSD;
                CreateDirectoryW(kAuditDir, &sa);
                LocalFree(pSD);
            }
            else
            {
                CreateDirectoryW(kAuditDir, nullptr);
            }
            ApplyStrictFileAcl(kAuditDir);
        }
    }

    // Writes a sanitized audit event. NEVER pass PINs, passwords, or hashes to this function.
    inline void WriteAuditEvent(
        _In_ PCWSTR eventName,
        _In_opt_ PCWSTR slotLabel,
        DWORD failCount,
        bool lockedOut,
        DWORD backoffSeconds)
    {
        EnsureAuditDirectory();

        HANDLE hFile = CreateFileW(
            kAuditFile,
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);

        if (hFile == INVALID_HANDLE_VALUE)
        {
            return;
        }

        SYSTEMTIME st;
        GetLocalTime(&st);

        wchar_t wideLine[512];
        HRESULT hr = StringCchPrintfW(
            wideLine,
            ARRAYSIZE(wideLine),
            L"[%04u-%02u-%02u %02u:%02u:%02u] event=%s slot=%s fail_count=%lu locked_out=%u backoff_sec=%lu\r\n",
            st.wYear, st.wMonth, st.wDay,
            st.wHour, st.wMinute, st.wSecond,
            (eventName != nullptr) ? eventName : L"UNKNOWN",
            (slotLabel != nullptr) ? slotLabel : L"NONE",
            failCount,
            lockedOut ? 1u : 0u,
            backoffSeconds);

        if (SUCCEEDED(hr))
        {
            char utf8Line[1024];
            int cbUtf8 = WideCharToMultiByte(
                CP_UTF8, 0,
                wideLine, -1,
                utf8Line, sizeof(utf8Line),
                nullptr, nullptr);

            if (cbUtf8 > 1)
            {
                DWORD dwWritten = 0;
                WriteFile(hFile, utf8Line, static_cast<DWORD>(cbUtf8 - 1), &dwWritten, nullptr);
            }
        }

        CloseHandle(hFile);
    }
}
