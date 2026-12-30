#pragma once

#include <windows.h>
#include <bcrypt.h>

inline HRESULT ComputeSha256Utf16Le(_In_ PCWSTR pwzInput, _Out_writes_bytes_(32) BYTE outHash[32])
{
    if (pwzInput == nullptr || outHash == nullptr)
    {
        return E_INVALIDARG;
    }

    ZeroMemory(outHash, 32);

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    PBYTE pbHashObject = nullptr;
    DWORD cbHashObject = 0;
    DWORD cbData = 0;
    DWORD cbHash = 0;

    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status < 0)
    {
        return HRESULT_FROM_NT(status);
    }

    HRESULT hr = S_OK;
    status = BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PBYTE>(&cbHashObject), sizeof(cbHashObject), &cbData, 0);
    if (status < 0)
    {
        hr = HRESULT_FROM_NT(status);
    }

    if (SUCCEEDED(hr))
    {
        status = BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PBYTE>(&cbHash), sizeof(cbHash), &cbData, 0);
        if (status < 0 || cbHash != 32)
        {
            hr = (status < 0) ? HRESULT_FROM_NT(status) : E_UNEXPECTED;
        }
    }

    if (SUCCEEDED(hr))
    {
        pbHashObject = static_cast<PBYTE>(HeapAlloc(GetProcessHeap(), 0, cbHashObject));
        if (pbHashObject == nullptr)
        {
            hr = E_OUTOFMEMORY;
        }
    }

    if (SUCCEEDED(hr))
    {
        status = BCryptCreateHash(hAlg, &hHash, pbHashObject, cbHashObject, nullptr, 0, 0);
        if (status < 0)
        {
            hr = HRESULT_FROM_NT(status);
        }
    }

    if (SUCCEEDED(hr))
    {
        size_t cchInput = wcslen(pwzInput);
        if (cchInput > (MAXDWORD / sizeof(wchar_t)))
        {
            hr = HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
        }
        else
        {
            ULONG cbInput = static_cast<ULONG>(cchInput * sizeof(wchar_t));
            status = BCryptHashData(
                hHash,
                reinterpret_cast<PUCHAR>(const_cast<PWSTR>(pwzInput)),
                cbInput,
                0);
            if (status < 0)
            {
                hr = HRESULT_FROM_NT(status);
            }
        }
    }

    if (SUCCEEDED(hr))
    {
        status = BCryptFinishHash(hHash, outHash, 32, 0);
        if (status < 0)
        {
            hr = HRESULT_FROM_NT(status);
        }
    }

    if (hHash != nullptr)
    {
        BCryptDestroyHash(hHash);
    }
    if (pbHashObject != nullptr)
    {
        SecureZeroMemory(pbHashObject, cbHashObject);
        HeapFree(GetProcessHeap(), 0, pbHashObject);
    }
    if (hAlg != nullptr)
    {
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    return hr;
}

inline bool ConstantTimeHashEqual(_In_reads_bytes_(32) const BYTE a[32], _In_reads_bytes_(32) const BYTE b[32])
{
    BYTE diff = 0;
    for (size_t i = 0; i < 32; ++i)
    {
        diff |= static_cast<BYTE>(a[i] ^ b[i]);
    }
    return (diff == 0);
}
