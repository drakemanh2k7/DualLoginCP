//
// DualLoginCP - ICredentialProvider implementation (single standalone tile + auto-logon + silent probe)
//

#pragma once

#include "helpers.h"
#include <windows.h>
#include <strsafe.h>
#include <new>

class CSampleCredential;

class CSampleProvider : public ICredentialProvider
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
            QITABENT(CSampleProvider, ICredentialProvider),
            {0},
        };
        return QISearch(this, qit, riid, ppv);
    }

public:
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags);
    IFACEMETHODIMP SetSerialization(_In_ CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION const *pcpcs);

    IFACEMETHODIMP Advise(_In_ ICredentialProviderEvents *pcpe, _In_ UINT_PTR upAdviseContext);
    IFACEMETHODIMP UnAdvise();

    IFACEMETHODIMP GetFieldDescriptorCount(_Out_ DWORD *pdwCount);
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, _Outptr_result_nullonfailure_ CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR **ppcpfd);

    IFACEMETHODIMP GetCredentialCount(_Out_ DWORD *pdwCount,
                                      _Out_ DWORD *pdwDefault,
                                      _Out_ BOOL *pbAutoLogonWithDefault);
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex,
                                   _Outptr_result_nullonfailure_ ICredentialProviderCredential **ppcpc);

    // Invoked by CSampleCredential for instant Quick PIN auto-logon (synchronous on UI thread)
    void TriggerAutoLogon();

    // Invoked by CSampleCredential from ReportResult to silently continue probing the next slot
    void TriggerAutoLogonAsync(DWORD delayMs);

    friend HRESULT CSample_CreateInstance(_In_ REFIID riid, _Outptr_ void **ppv);

protected:
    CSampleProvider();
    __override ~CSampleProvider();

private:
    struct AsyncTriggerCtx
    {
        CSampleProvider *pProvider;
        DWORD            delayMs;
    };

    static DWORD WINAPI _AsyncTriggerThreadProc(_In_ LPVOID lpParam);
    void _FireCredentialsChanged();

    void _ReleaseEnumeratedCredentials();
    void _CreateEnumeratedCredentials();
    HRESULT _EnumerateCredentials();

private:
    long                                _cRef;
    CRITICAL_SECTION                    _cs;
    CSampleCredential                   *_pCredential;
    ICredentialProviderEvents           *_pcpe;
    UINT_PTR                            _upAdviseContext;
    bool                                _fRecreateEnumeratedCredentials;
    bool                                _fAutoLogonPending;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO  _cpus;
};
