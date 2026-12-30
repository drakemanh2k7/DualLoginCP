//
// DualLoginCP - ICredentialProvider implementation (single standalone tile + auto-logon + silent probe)
//

#include <initguid.h>
#include "CSampleProvider.h"
#include "CSampleCredential.h"
#include "guid.h"
#include "PinVault.h"
#include "DebugLog.h"

CSampleProvider::CSampleProvider() :
    _cRef(1),
    _pCredential(nullptr),
    _pcpe(nullptr),
    _upAdviseContext(0),
    _fRecreateEnumeratedCredentials(false),
    _fAutoLogonPending(false),
    _cpus(CPUS_INVALID)
{
    InitializeCriticalSection(&_cs);
    DllAddRef();
    DebugLog(L"CSampleProvider::ctor");
}

CSampleProvider::~CSampleProvider()
{
    DebugLog(L"CSampleProvider::dtor");
    _ReleaseEnumeratedCredentials();

    EnterCriticalSection(&_cs);
    if (_pcpe != nullptr)
    {
        _pcpe->Release();
        _pcpe = nullptr;
    }
    _upAdviseContext = 0;
    LeaveCriticalSection(&_cs);

    DeleteCriticalSection(&_cs);
    DllRelease();
}

HRESULT CSampleProvider::SetUsageScenario(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD dwFlags)
{
    HRESULT hr;

    switch (cpus)
    {
    case CPUS_LOGON:
    case CPUS_UNLOCK_WORKSTATION:
        _cpus = cpus;
        _fRecreateEnumeratedCredentials = true;
        _fAutoLogonPending = false;
        // Enforce reboot-lock check immediately when LogonUI initializes this provider
        PinVault::LoadAndEnforceLockoutState();
        hr = S_OK;
        break;

    case CPUS_CHANGE_PASSWORD:
    case CPUS_CREDUI:
        hr = E_NOTIMPL;
        break;

    default:
        hr = E_INVALIDARG;
        break;
    }

    DebugLogFmt(L"CSampleProvider::SetUsageScenario(cpus=%d, dwFlags=0x%08lX) -> hr=0x%08lX",
        static_cast<int>(cpus), dwFlags, static_cast<unsigned long>(hr));

    return hr;
}

HRESULT CSampleProvider::SetSerialization(
    _In_ CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION const * /*pcpcs*/)
{
    return E_NOTIMPL;
}

HRESULT CSampleProvider::Advise(
    _In_ ICredentialProviderEvents *pcpe,
    _In_ UINT_PTR upAdviseContext)
{
    EnterCriticalSection(&_cs);
    if (_pcpe != nullptr)
    {
        _pcpe->Release();
        _pcpe = nullptr;
    }
    _upAdviseContext = 0;

    if (pcpe != nullptr)
    {
        _pcpe = pcpe;
        _pcpe->AddRef();
        _upAdviseContext = upAdviseContext;
    }
    LeaveCriticalSection(&_cs);

    DebugLog(L"CSampleProvider::Advise");
    return S_OK;
}

HRESULT CSampleProvider::UnAdvise()
{
    EnterCriticalSection(&_cs);
    if (_pcpe != nullptr)
    {
        _pcpe->Release();
        _pcpe = nullptr;
    }
    _upAdviseContext = 0;
    LeaveCriticalSection(&_cs);

    DebugLog(L"CSampleProvider::UnAdvise");
    return S_OK;
}

void CSampleProvider::_FireCredentialsChanged()
{
    ICredentialProviderEvents *pcpeLocal = nullptr;
    UINT_PTR ctxLocal = 0;

    EnterCriticalSection(&_cs);
    if (_pcpe != nullptr)
    {
        pcpeLocal = _pcpe;
        pcpeLocal->AddRef();
        ctxLocal = _upAdviseContext;
    }
    LeaveCriticalSection(&_cs);

    if (pcpeLocal != nullptr)
    {
        pcpeLocal->CredentialsChanged(ctxLocal);
        pcpeLocal->Release();
    }
}

void CSampleProvider::TriggerAutoLogon()
{
    DebugLog(L"CSampleProvider::TriggerAutoLogon");
    _fAutoLogonPending = true;
    _FireCredentialsChanged();
}

DWORD WINAPI CSampleProvider::_AsyncTriggerThreadProc(_In_ LPVOID lpParam)
{
    AsyncTriggerCtx *pCtx = static_cast<AsyncTriggerCtx *>(lpParam);
    if (pCtx != nullptr)
    {
        if (pCtx->delayMs > 0)
        {
            Sleep(pCtx->delayMs);
        }
        if (pCtx->pProvider != nullptr)
        {
            pCtx->pProvider->_FireCredentialsChanged();
            pCtx->pProvider->Release();
        }
        delete pCtx;
    }
    return 0;
}

void CSampleProvider::TriggerAutoLogonAsync(DWORD delayMs)
{
    DebugLogFmt(L"CSampleProvider::TriggerAutoLogonAsync(delayMs=%lu)", delayMs);
    _fAutoLogonPending = true;

    AsyncTriggerCtx *pCtx = new(std::nothrow) AsyncTriggerCtx();
    if (pCtx != nullptr)
    {
        AddRef();
        pCtx->pProvider = this;
        pCtx->delayMs = delayMs;
        HANDLE hThread = CreateThread(nullptr, 0, _AsyncTriggerThreadProc, pCtx, 0, nullptr);
        if (hThread != nullptr)
        {
            CloseHandle(hThread);
            return;
        }
        Release();
        delete pCtx;
    }

    // Fallback to synchronous trigger if thread creation fails
    _FireCredentialsChanged();
}

HRESULT CSampleProvider::GetFieldDescriptorCount(
    _Out_ DWORD *pdwCount)
{
    *pdwCount = SFI_NUM_FIELDS;
    return S_OK;
}

HRESULT CSampleProvider::GetFieldDescriptorAt(
    DWORD dwIndex,
    _Outptr_result_nullonfailure_ CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR **ppcpfd)
{
    HRESULT hr;
    *ppcpfd = nullptr;

    if ((dwIndex < SFI_NUM_FIELDS) && ppcpfd)
    {
        hr = FieldDescriptorCoAllocCopy(s_rgCredProvFieldDescriptors[dwIndex], ppcpfd);
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

HRESULT CSampleProvider::GetCredentialCount(
    _Out_ DWORD *pdwCount,
    _Out_ DWORD *pdwDefault,
    _Out_ BOOL *pbAutoLogonWithDefault)
{
    *pdwCount = 0;
    *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = FALSE;

    if (_fRecreateEnumeratedCredentials && !_fAutoLogonPending)
    {
        _fRecreateEnumeratedCredentials = false;
        _ReleaseEnumeratedCredentials();
        _CreateEnumeratedCredentials();
    }

    if (_pCredential != nullptr)
    {
        *pdwCount = 1;
        *pdwDefault = 0;
        if (_fAutoLogonPending)
        {
            _fAutoLogonPending = false;
            *pbAutoLogonWithDefault = TRUE;
        }
    }

    DebugLogFmt(L"CSampleProvider::GetCredentialCount -> count=%lu, default=%lu, autoLogon=%d",
        *pdwCount, *pdwDefault, *pbAutoLogonWithDefault ? 1 : 0);

    return S_OK;
}

HRESULT CSampleProvider::GetCredentialAt(
    DWORD dwIndex,
    _Outptr_result_nullonfailure_ ICredentialProviderCredential **ppcpc)
{
    HRESULT hr = E_INVALIDARG;
    *ppcpc = nullptr;

    if ((dwIndex == 0) && (_pCredential != nullptr) && ppcpc)
    {
        hr = _pCredential->QueryInterface(IID_PPV_ARGS(ppcpc));
    }

    DebugLogFmt(L"CSampleProvider::GetCredentialAt(dwIndex=%lu) -> hr=0x%08lX",
        dwIndex, static_cast<unsigned long>(hr));

    return hr;
}

void CSampleProvider::_CreateEnumeratedCredentials()
{
    switch (_cpus)
    {
    case CPUS_LOGON:
    case CPUS_UNLOCK_WORKSTATION:
        _EnumerateCredentials();
        break;
    default:
        break;
    }
}

void CSampleProvider::_ReleaseEnumeratedCredentials()
{
    if (_pCredential != nullptr)
    {
        _pCredential->DetachProvider();
        _pCredential->Release();
        _pCredential = nullptr;
    }
}

HRESULT CSampleProvider::_EnumerateCredentials()
{
    HRESULT hr = E_OUTOFMEMORY;
    _pCredential = new(std::nothrow) CSampleCredential();
    if (_pCredential != nullptr)
    {
        hr = _pCredential->Initialize(_cpus, s_rgCredProvFieldDescriptors, s_rgFieldStatePairs, this);
        if (FAILED(hr))
        {
            _pCredential->DetachProvider();
            _pCredential->Release();
            _pCredential = nullptr;
        }
    }

    DebugLogFmt(L"CSampleProvider::_EnumerateCredentials -> hr=0x%08lX",
        static_cast<unsigned long>(hr));

    return hr;
}

HRESULT CSample_CreateInstance(_In_ REFIID riid, _Outptr_ void **ppv)
{
    HRESULT hr;
    CSampleProvider *pProvider = new(std::nothrow) CSampleProvider();
    if (pProvider)
    {
        hr = pProvider->QueryInterface(riid, ppv);
        pProvider->Release();
    }
    else
    {
        hr = E_OUTOFMEMORY;
    }
    return hr;
}
