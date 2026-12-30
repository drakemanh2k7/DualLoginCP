//
// DualLoginCP - ICredentialProviderCredential implementation
// Supports:
//   - 100% Registry-driven configuration (HKLM\SOFTWARE\DualLoginCP\Slot1|Slot2)
//   - Quick PIN auto-logon (no Enter required) for both accounts
//   - Full password fallback on the exact same input field
//   - 3 configurable Password Recovery Modes:
//       * SilentFallback     (Method 1)
//       * ContextualRecovery (Method 2)
//       * Hybrid             (Method 1 + Method 2, Recommended)
//

#pragma once

#include <windows.h>
#include <strsafe.h>
#include <shlguid.h>
#include <propkey.h>
#include <string>
#include "common.h"
#include "Dll.h"
#include "resource.h"
#include "DebugLog.h"
#include "PinVault.h"

class CSampleProvider;

// Windows 10/11 extended credential interface for transparent PNG/image buffer tiles.
MIDL_INTERFACE("64a5010e-4363-41f8-9738-19045c20dabc")
ICredentialProviderCredential3 : public ICredentialProviderCredential2
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetBitmapBufferValue(
        _In_ DWORD dwFieldID,
        _Out_ DWORD *pImageBufferSize,
        _Outptr_result_bytebuffer_(*pImageBufferSize) BYTE **ppImageBuffer) = 0;
};

class CSampleCredential : public ICredentialProviderCredential3,
                          public ICredentialProviderCredentialWithFieldOptions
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
            QITABENT(CSampleCredential, ICredentialProviderCredential),
            QITABENT(CSampleCredential, ICredentialProviderCredential3),
            QITABENT(CSampleCredential, ICredentialProviderCredentialWithFieldOptions),
            {0},
        };
        return QISearch(this, qit, riid, ppv);
    }

public:
    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(_In_ ICredentialProviderCredentialEvents *pcpce);
    IFACEMETHODIMP UnAdvise();

    IFACEMETHODIMP SetSelected(_Out_ BOOL *pbAutoLogon);
    IFACEMETHODIMP SetDeselected();

    IFACEMETHODIMP GetFieldState(DWORD dwFieldID,
                                 _Out_ CREDENTIAL_PROVIDER_FIELD_STATE *pcpfs,
                                 _Out_ CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE *pcpfis);

    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, _Outptr_result_nullonfailure_ PWSTR *ppwsz);
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, _Outptr_result_nullonfailure_ HBITMAP *phbmp);
    IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, _Out_ BOOL *pbChecked, _Outptr_result_nullonfailure_ PWSTR *ppwszLabel);
    IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, _Out_ DWORD *pcItems, _Deref_out_range_(<, *pcItems) _Out_ DWORD *pdwSelectedItem);
    IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, _Outptr_result_nullonfailure_ PWSTR *ppwszItem);
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, _Out_ DWORD *pdwAdjacentTo);

    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, _In_ PCWSTR pwz);
    IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked);
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem);
    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID);

    IFACEMETHODIMP GetSerialization(_Out_ CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *pcpgsr,
                                    _Out_ CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *pcpcs,
                                    _Outptr_result_maybenull_ PWSTR *ppwszOptionalStatusText,
                                    _Out_ CREDENTIAL_PROVIDER_STATUS_ICON *pcpsiOptionalStatusIcon);
    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus,
                                NTSTATUS ntsSubstatus,
                                _Outptr_result_maybenull_ PWSTR *ppwszOptionalStatusText,
                                _Out_ CREDENTIAL_PROVIDER_STATUS_ICON *pcpsiOptionalStatusIcon);

    // ICredentialProviderCredential2 (base of ICredentialProviderCredential3; not directly advertised in QI)
    IFACEMETHODIMP GetUserSid(_Outptr_result_nullonfailure_ PWSTR *ppszSid);

    // ICredentialProviderCredential3
    IFACEMETHODIMP GetBitmapBufferValue(
        _In_ DWORD dwFieldID,
        _Out_ DWORD *pImageBufferSize,
        _Outptr_result_bytebuffer_(*pImageBufferSize) BYTE **ppImageBuffer);

    // ICredentialProviderCredentialWithFieldOptions
    IFACEMETHODIMP GetFieldOptions(DWORD dwFieldID,
                                   _Out_ CREDENTIAL_PROVIDER_CREDENTIAL_FIELD_OPTIONS *pcpcfo);

public:
    HRESULT Initialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                       _In_ CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR const *rgcpfd,
                       _In_ FIELD_STATE_PAIR const *rgfsp,
                       _In_opt_ CSampleProvider *pProvider);
    void DetachProvider();
    CSampleCredential();

private:
    enum class AuthAttemptMode
    {
        None = 0,
        PinAutoLogon,
        FullPasswordMatch,
        SilentProbe,
        ContextualRecovery,
    };

    virtual ~CSampleCredential();
    void _ClearPasswordField(bool fNotifyUi);
    void _ClearPendingAutoLogon();
    void _ClearProbeState();
    void _ClearContextualRecovery(bool fRestoreTitle);
    void _SetTileTitle(_In_ PCWSTR pwzTitle, bool fNotifyUi);
    bool _ResolveSlotAccount(int slotIndex, _Out_ std::wstring &outDomain, _Out_ std::wstring &outUser);
    bool _TryMatchFullPassword(
        _In_reads_bytes_(32) const BYTE inputHash[32],
        _Out_ int &outSlot,
        _Out_ std::wstring &outDomain,
        _Out_ std::wstring &outUser);
    HRESULT _PackAndFinalizeCredential(
        _In_ PCWSTR pwzTargetDomain,
        _In_ PCWSTR pwzTargetUser,
        _In_ PCWSTR pwzSecretPassword,
        _Out_ CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *pcpgsr,
        _Out_ CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *pcpcs);

    long                                  _cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO    _cpus;
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR  _rgCredProvFieldDescriptors[SFI_NUM_FIELDS];
    FIELD_STATE_PAIR                      _rgFieldStatePairs[SFI_NUM_FIELDS];
    PWSTR                                 _rgFieldStrings[SFI_NUM_FIELDS];
    ICredentialProviderCredentialEvents2  *_pCredProvCredentialEvents;
    CSampleProvider                       *_pProvider;

    DWORD                                 _slot1PinLen;
    DWORD                                 _slot2PinLen;
    PinVault::RecoveryMode                _recoveryMode;

    // Quick PIN auto-logon pending state
    bool                                  _fAutoLogonReady;
    int                                   _pendingSlot;
    std::wstring                          _pendingDomain;
    std::wstring                          _pendingUsername;
    PinVault::SecureWString               _pendingRealPassword;

    // In-flight attempt & Silent Fallback / Auto-Sync state machine
    AuthAttemptMode                       _attemptMode;
    int                                   _attemptSlot;
    int                                   _probeSlots[2];
    int                                   _probeCount;
    int                                   _probeIndex;
    bool                                  _fProbeContinuePending;
    PinVault::SecureWString               _probePassword;

    // Contextual Recovery state (Method 2 & Hybrid)
    bool                                  _fContextualRecoveryActive;
    int                                   _recoverySlot;
    std::wstring                          _recoveryDomain;
    std::wstring                          _recoveryUsername;
};
