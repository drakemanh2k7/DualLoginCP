//
// DualLoginCP - ICredentialProviderFilter implementation
// Safety guarantee:
//   1. NEVER filters CPUS_CREDUI (UAC elevation prompts) or CPUS_CHANGE_PASSWORD.
//   2. ONLY hides default Windows credential providers when at least one valid slot
//      is configured in HKLM\SOFTWARE\DualLoginCP\Slot1|Slot2 (or static fallback).
//      If unconfigured, passes through completely so the user is never locked out.
//

#include <new>
#include "CSampleFilter.h"
#include "Dll.h"
#include "guid.h"
#include "PinVault.h"
#include "DebugLog.h"

#ifdef DUALLOGIN_USE_STATIC_FALLBACK
#include "ConfigHashes.h"
#endif

static bool HasAnyConfiguredSlotForFilter()
{
    if (PinVault::HasAnyValidConfiguredSlot())
    {
        return true;
    }

#ifdef DUALLOGIN_USE_STATIC_FALLBACK
    if ((DOMAIN_USER_1[0] != L'\0' && NAME_USER_1[0] != L'\0') ||
        (DOMAIN_USER_2[0] != L'\0' && NAME_USER_2[0] != L'\0'))
    {
        return true;
    }
#endif

    return false;
}

CSampleFilter::CSampleFilter() :
    _cRef(1)
{
    DllAddRef();
    DebugLog(L"CSampleFilter::ctor");
}

CSampleFilter::~CSampleFilter()
{
    DebugLog(L"CSampleFilter::dtor");
    DllRelease();
}

HRESULT CSampleFilter::Filter(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD dwFlags,
    GUID *rgclsidProviders,
    BOOL *rgbAllow,
    DWORD cProviders)
{
    // CRITICAL: Only filter CPUS_LOGON and CPUS_UNLOCK_WORKSTATION.
    // Never filter CPUS_CREDUI (UAC elevation prompts) or CPUS_CHANGE_PASSWORD.
    if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION)
    {
        DebugLogFmt(L"CSampleFilter::Filter(cpus=%d, dwFlags=0x%08lX) -> pass-through (scenario)",
            static_cast<int>(cpus), dwFlags);
        return S_OK;
    }

    if (rgclsidProviders == nullptr || rgbAllow == nullptr)
    {
        return E_INVALIDARG;
    }

    // SAFETY: If no valid slot is configured in Registry (e.g. fresh install before
    // running configuration, or Registry cleared), pass-through completely so Windows
    // default login tiles remain visible and the user can NEVER be locked out.
    if (!HasAnyConfiguredSlotForFilter())
    {
        DebugLogFmt(L"CSampleFilter::Filter(cpus=%d) -> pass-through (no configured slots)",
            static_cast<int>(cpus));
        return S_OK;
    }

    DWORD dwAllowed = 0;
    DWORD dwBlocked = 0;

    for (DWORD i = 0; i < cProviders; i++)
    {
        if (IsEqualGUID(rgclsidProviders[i], CLSID_CSample))
        {
            rgbAllow[i] = TRUE;
            dwAllowed++;
        }
        else
        {
            rgbAllow[i] = FALSE;
            dwBlocked++;
        }
    }

    DebugLogFmt(L"CSampleFilter::Filter(cpus=%d, dwFlags=0x%08lX, total=%lu) -> allowed=%lu, blocked=%lu",
        static_cast<int>(cpus), dwFlags, cProviders, dwAllowed, dwBlocked);

    return S_OK;
}

HRESULT CSampleFilter::UpdateRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION * /*pcpcsIn*/,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION * /*pcpcsOut*/)
{
    return E_NOTIMPL;
}

HRESULT CSampleFilter_CreateInstance(_In_ REFIID riid, _Outptr_ void **ppv)
{
    HRESULT hr;
    CSampleFilter *pFilter = new(std::nothrow) CSampleFilter();
    if (pFilter != nullptr)
    {
        hr = pFilter->QueryInterface(riid, ppv);
        pFilter->Release();
    }
    else
    {
        hr = E_OUTOFMEMORY;
    }
    return hr;
}
