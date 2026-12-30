//
// DualLoginCP - ICredentialProviderFilter implementation
// Hides default Windows credential providers on Logon / Unlock ONLY.
// NEVER filters CPUS_CREDUI so UAC dialogs remain intact.
//

#pragma once

#include <windows.h>
#include <credentialprovider.h>
#include <shlwapi.h>

class CSampleFilter : public ICredentialProviderFilter
{
public:
    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef()
    {
        return InterlockedIncrement(&_cRef);
    }

    IFACEMETHODIMP_(ULONG) Release()
    {
        long cRef = InterlockedDecrement(&_cRef);
        if (!cRef)
        {
            delete this;
        }
        return cRef;
    }

    IFACEMETHODIMP QueryInterface(_In_ REFIID riid, _COM_Outptr_ void **ppv)
    {
        static const QITAB qit[] =
        {
            QITABENT(CSampleFilter, ICredentialProviderFilter),
            {0},
        };
        return QISearch(this, qit, riid, ppv);
    }

public:
    // ICredentialProviderFilter
    IFACEMETHODIMP Filter(
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        DWORD dwFlags,
        GUID *rgclsidProviders,
        BOOL *rgbAllow,
        DWORD cProviders);

    IFACEMETHODIMP UpdateRemoteCredential(
        const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *pcpcsIn,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *pcpcsOut);

    friend HRESULT CSampleFilter_CreateInstance(_In_ REFIID riid, _Outptr_ void **ppv);

protected:
    CSampleFilter();
    virtual ~CSampleFilter();

private:
    long _cRef;
};
