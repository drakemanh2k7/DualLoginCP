//
// DualLoginCP - DLL exports and Class Factory for Provider & Filter
//

#include <windows.h>
#include <unknwn.h>
#include <new>
#include "Dll.h"
#include "helpers.h"

static long g_cRef = 0;
HINSTANCE g_hinst = nullptr;

extern HRESULT CSample_CreateInstance(_In_ REFIID riid, _Outptr_ void **ppv);
extern HRESULT CSampleFilter_CreateInstance(_In_ REFIID riid, _Outptr_ void **ppv);
EXTERN_C const GUID CLSID_CSample;
EXTERN_C const GUID CLSID_CSampleFilter;

class CClassFactory : public IClassFactory
{
public:
    explicit CClassFactory(_In_ REFCLSID rclsid) :
        _cRef(1),
        _clsid(rclsid)
    {
    }

    // IUnknown
    IFACEMETHODIMP QueryInterface(_In_ REFIID riid, _COM_Outptr_ void **ppv)
    {
        static const QITAB qit[] =
        {
            QITABENT(CClassFactory, IClassFactory),
            { 0 },
        };
        return QISearch(this, qit, riid, ppv);
    }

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

    // IClassFactory
    IFACEMETHODIMP CreateInstance(_In_opt_ IUnknown *pUnkOuter, _In_ REFIID riid, _COM_Outptr_ void **ppv)
    {
        *ppv = nullptr;
        if (pUnkOuter != nullptr)
        {
            return CLASS_E_NOAGGREGATION;
        }

        if (IsEqualCLSID(_clsid, CLSID_CSample))
        {
            return CSample_CreateInstance(riid, ppv);
        }
        if (IsEqualCLSID(_clsid, CLSID_CSampleFilter))
        {
            return CSampleFilter_CreateInstance(riid, ppv);
        }

        return CLASS_E_CLASSNOTAVAILABLE;
    }

    IFACEMETHODIMP LockServer(_In_ BOOL bLock)
    {
        if (bLock)
        {
            DllAddRef();
        }
        else
        {
            DllRelease();
        }
        return S_OK;
    }

private:
    ~CClassFactory()
    {
    }

    long _cRef;
    CLSID _clsid;
};

HRESULT CClassFactory_CreateInstance(_In_ REFCLSID rclsid, _In_ REFIID riid, _COM_Outptr_ void **ppv)
{
    *ppv = nullptr;

    if (!IsEqualCLSID(rclsid, CLSID_CSample) && !IsEqualCLSID(rclsid, CLSID_CSampleFilter))
    {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    HRESULT hr = E_OUTOFMEMORY;
    CClassFactory *pcf = new(std::nothrow) CClassFactory(rclsid);
    if (pcf != nullptr)
    {
        hr = pcf->QueryInterface(riid, ppv);
        pcf->Release();
    }
    return hr;
}

void DllAddRef()
{
    InterlockedIncrement(&g_cRef);
}

void DllRelease()
{
    InterlockedDecrement(&g_cRef);
}

STDAPI DllCanUnloadNow()
{
    return (g_cRef > 0) ? S_FALSE : S_OK;
}

STDAPI DllGetClassObject(_In_ REFCLSID rclsid, _In_ REFIID riid, _COM_Outptr_ void **ppv)
{
    return CClassFactory_CreateInstance(rclsid, riid, ppv);
}

STDAPI_(BOOL) DllMain(_In_ HINSTANCE hinstDll, _In_ DWORD dwReason, _In_ void *)
{
    switch (dwReason)
    {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hinstDll);
        break;
    case DLL_PROCESS_DETACH:
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    }

    g_hinst = hinstDll;
    return TRUE;
}
