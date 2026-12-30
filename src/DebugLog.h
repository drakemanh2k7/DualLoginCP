#pragma once

#include <windows.h>
#include <strsafe.h>
#include <stdarg.h>

// Debug logging is enabled ONLY in _DEBUG builds; Release builds compile to no-ops.
#ifdef _DEBUG
#define DUALLOGIN_ENABLE_LOG 1
#else
#define DUALLOGIN_ENABLE_LOG 0
#endif

#if DUALLOGIN_ENABLE_LOG

inline void DebugLog(_In_ PCWSTR msg)
{
    if (msg == nullptr)
    {
        return;
    }

    HANDLE hFile = CreateFileW(
        L"C:\\Temp\\cp_debug.log",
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

    wchar_t wideLine[1024];
    HRESULT hr = StringCchPrintfW(
        wideLine,
        ARRAYSIZE(wideLine),
        L"[%04u-%02u-%02u %02u:%02u:%02u.%03u] [PID:%lu TID:%lu] %s\r\n",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        GetCurrentProcessId(),
        GetCurrentThreadId(),
        msg);

    if (SUCCEEDED(hr))
    {
        char utf8Line[2048];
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

inline void DebugLogFmt(_In_ _Printf_format_string_ PCWSTR fmt, ...)
{
    wchar_t buf[768];
    va_list args;
    va_start(args, fmt);
    HRESULT hr = StringCchVPrintfW(buf, ARRAYSIZE(buf), fmt, args);
    va_end(args);

    if (SUCCEEDED(hr))
    {
        DebugLog(buf);
    }
}

#else

inline void DebugLog(_In_ PCWSTR) {}
inline void DebugLogFmt(_In_ PCWSTR, ...) {}

#endif
