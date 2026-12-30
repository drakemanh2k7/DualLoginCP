//
// DualLoginCP - Single-field credential tile supporting:
//   - 100% Registry-driven account & Quick PIN storage (zero personal data in DLL)
//   - Quick PIN auto-logon (no Enter required) for both accounts
//   - Full password fallback on the exact same input field
//   - 3 Password Recovery Modes (SilentFallback, ContextualRecovery, Hybrid)
//   - Exponential backoff, 5-attempt persistent lockout, Reboot Lock, and PinNeedsResync
//   - Safe deferred ResetLockoutState ONLY inside ReportResult(STATUS_SUCCESS)
//

#ifndef WIN32_NO_STATUS
#include <ntstatus.h>
#define WIN32_NO_STATUS
#endif
#include <unknwn.h>
#include "CSampleCredential.h"
#include "CSampleProvider.h"
#include "guid.h"
#include "Sha256Helper.h"
#include "AuditLog.h"
#include "DebugLog.h"

#ifdef DUALLOGIN_USE_STATIC_FALLBACK
#include "ConfigHashes.h"
#endif

static constexpr size_t DUAL_LOGIN_SHA256_LEN = 32;
static constexpr PCWSTR kDefaultTileTitle = L"\u0110\u0103ng nh\u1EADp h\u1EC7 th\u1ED1ng";

CSampleCredential::CSampleCredential() :
    _cRef(1),
    _cpus(CPUS_INVALID),
    _pCredProvCredentialEvents(nullptr),
    _pProvider(nullptr),
    _slot1PinLen(0),
    _slot2PinLen(0),
    _recoveryMode(PinVault::RecoveryMode::Hybrid),
    _fAutoLogonReady(false),
    _pendingSlot(0),
    _attemptMode(AuthAttemptMode::None),
    _attemptSlot(0),
    _probeCount(0),
    _probeIndex(0),
    _fProbeContinuePending(false),
    _fContextualRecoveryActive(false),
    _recoverySlot(0)
{
    DllAddRef();

    _probeSlots[0] = 0;
    _probeSlots[1] = 0;

    ZeroMemory(_rgCredProvFieldDescriptors, sizeof(_rgCredProvFieldDescriptors));
    ZeroMemory(_rgFieldStatePairs, sizeof(_rgFieldStatePairs));
    ZeroMemory(_rgFieldStrings, sizeof(_rgFieldStrings));
}

CSampleCredential::~CSampleCredential()
{
    _ClearPendingAutoLogon();
    _ClearProbeState();
    _ClearContextualRecovery(false);

    if (_rgFieldStrings[SFI_PASSWORD] != nullptr)
    {
        size_t lenPassword = wcslen(_rgFieldStrings[SFI_PASSWORD]);
        SecureZeroMemory(_rgFieldStrings[SFI_PASSWORD], lenPassword * sizeof(*_rgFieldStrings[SFI_PASSWORD]));
    }

    for (int i = 0; i < ARRAYSIZE(_rgFieldStrings); i++)
    {
        CoTaskMemFree(_rgFieldStrings[i]);
        CoTaskMemFree(_rgCredProvFieldDescriptors[i].pszLabel);
    }

    if (_pCredProvCredentialEvents != nullptr)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }

    _pProvider = nullptr;
    DllRelease();
}

void CSampleCredential::DetachProvider()
{
    _pProvider = nullptr;
}

void CSampleCredential::_ClearPendingAutoLogon()
{
    _fAutoLogonReady = false;
    _pendingSlot = 0;
    _pendingDomain.clear();
    _pendingUsername.clear();
    _pendingRealPassword.Clear();
}

void CSampleCredential::_ClearProbeState()
{
    _probePassword.Clear();
    _probeSlots[0] = 0;
    _probeSlots[1] = 0;
    _probeCount = 0;
    _probeIndex = 0;
    _fProbeContinuePending = false;
}

void CSampleCredential::_SetTileTitle(_In_ PCWSTR pwzTitle, bool fNotifyUi)
{
    if (_rgFieldStrings[SFI_LARGE_TEXT] != nullptr)
    {
        CoTaskMemFree(_rgFieldStrings[SFI_LARGE_TEXT]);
        _rgFieldStrings[SFI_LARGE_TEXT] = nullptr;
    }

    HRESULT hr = SHStrDupW(pwzTitle, &_rgFieldStrings[SFI_LARGE_TEXT]);
    if (SUCCEEDED(hr) && fNotifyUi && _pCredProvCredentialEvents != nullptr)
    {
        _pCredProvCredentialEvents->SetFieldString(this, SFI_LARGE_TEXT, _rgFieldStrings[SFI_LARGE_TEXT]);
    }
}

void CSampleCredential::_ClearContextualRecovery(bool fRestoreTitle)
{
    _fContextualRecoveryActive = false;
    _recoverySlot = 0;
    _recoveryDomain.clear();
    _recoveryUsername.clear();
    if (fRestoreTitle)
    {
        _SetTileTitle(kDefaultTileTitle, true);
    }
}

void CSampleCredential::_ClearPasswordField(bool fNotifyUi)
{
    if (_rgFieldStrings[SFI_PASSWORD] != nullptr)
    {
        size_t lenPassword = wcslen(_rgFieldStrings[SFI_PASSWORD]);
        SecureZeroMemory(_rgFieldStrings[SFI_PASSWORD], lenPassword * sizeof(*_rgFieldStrings[SFI_PASSWORD]));
        CoTaskMemFree(_rgFieldStrings[SFI_PASSWORD]);
        _rgFieldStrings[SFI_PASSWORD] = nullptr;
    }

    HRESULT hr = SHStrDupW(L"", &_rgFieldStrings[SFI_PASSWORD]);
    if (SUCCEEDED(hr) && fNotifyUi && _pCredProvCredentialEvents != nullptr)
    {
        _pCredProvCredentialEvents->SetFieldString(this, SFI_PASSWORD, _rgFieldStrings[SFI_PASSWORD]);
    }
}

bool CSampleCredential::_ResolveSlotAccount(int slotIndex, _Out_ std::wstring &outDomain, _Out_ std::wstring &outUser)
{
    outDomain.clear();
    outUser.clear();

    PinVault::SlotMetadata meta;
    if (PinVault::LoadSlotMetadata(slotIndex, meta) && !meta.domain.empty() && !meta.username.empty())
    {
        outDomain = meta.domain;
        outUser   = meta.username;
        return true;
    }

#ifdef DUALLOGIN_USE_STATIC_FALLBACK
    if (slotIndex == 1 && DOMAIN_USER_1[0] != L'\0' && NAME_USER_1[0] != L'\0')
    {
        outDomain = DOMAIN_USER_1;
        outUser   = NAME_USER_1;
        return true;
    }
    if (slotIndex == 2 && DOMAIN_USER_2[0] != L'\0' && NAME_USER_2[0] != L'\0')
    {
        outDomain = DOMAIN_USER_2;
        outUser   = NAME_USER_2;
        return true;
    }
#endif

    return false;
}

bool CSampleCredential::_TryMatchFullPassword(
    _In_reads_bytes_(32) const BYTE inputHash[32],
    _Out_ int &outSlot,
    _Out_ std::wstring &outDomain,
    _Out_ std::wstring &outUser)
{
    outSlot = 0;
    outDomain.clear();
    outUser.clear();

    for (int slot = 1; slot <= 2; ++slot)
    {
        PinVault::SlotMetadata meta;
        bool hasReg = PinVault::LoadSlotMetadata(slot, meta);

        // Registry PasswordHash is authoritative when present.
        if (hasReg && meta.hasPasswordHash)
        {
            if (ConstantTimeHashEqual(inputHash, meta.passwordHash))
            {
                outSlot   = slot;
                outDomain = meta.domain;
                outUser   = meta.username;
                return true;
            }
        }
#ifdef DUALLOGIN_USE_STATIC_FALLBACK
        else
        {
            const BYTE *compiledHash = (slot == 1) ? HASH_USER_1 : HASH_USER_2;
            if (ConstantTimeHashEqual(inputHash, compiledHash))
            {
                outSlot   = slot;
                outDomain = (slot == 1) ? DOMAIN_USER_1 : DOMAIN_USER_2;
                outUser   = (slot == 1) ? NAME_USER_1   : NAME_USER_2;
                return true;
            }
        }
#endif
    }

    return false;
}

HRESULT CSampleCredential::Initialize(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    _In_ CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR const *rgcpfd,
    _In_ FIELD_STATE_PAIR const *rgfsp,
    _In_opt_ CSampleProvider *pProvider)
{
    HRESULT hr = S_OK;
    _cpus = cpus;
    _pProvider = pProvider;
    _recoveryMode = PinVault::LoadRecoveryMode();

    // Cache configured Quick PIN lengths (skip slots flagged PinNeedsResync == 1)
    PinVault::SlotMetadata m1, m2;
    _slot1PinLen = (PinVault::LoadSlotMetadata(1, m1) && !m1.pinNeedsResync) ? m1.pinLength : 0;
    _slot2PinLen = (PinVault::LoadSlotMetadata(2, m2) && !m2.pinNeedsResync) ? m2.pinLength : 0;

    for (DWORD i = 0; SUCCEEDED(hr) && i < ARRAYSIZE(_rgCredProvFieldDescriptors); i++)
    {
        _rgFieldStatePairs[i] = rgfsp[i];
        hr = FieldDescriptorCopy(rgcpfd[i], &_rgCredProvFieldDescriptors[i]);
    }

    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(L"DualLoginCP", &_rgFieldStrings[SFI_LABEL]);
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(kDefaultTileTitle, &_rgFieldStrings[SFI_LARGE_TEXT]);
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(L"", &_rgFieldStrings[SFI_PASSWORD]);
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(L"\u0110\u0103ng nh\u1EADp", &_rgFieldStrings[SFI_SUBMIT_BUTTON]);
    }

    DebugLogFmt(L"CSampleCredential::Initialize(cpus=%d, mode=%s, pinLen1=%lu, pinLen2=%lu) -> hr=0x%08lX",
        static_cast<int>(cpus),
        PinVault::RecoveryModeToString(_recoveryMode),
        _slot1PinLen, _slot2PinLen, static_cast<unsigned long>(hr));

    return hr;
}

HRESULT CSampleCredential::Advise(_In_ ICredentialProviderCredentialEvents *pcpce)
{
    if (_pCredProvCredentialEvents != nullptr)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }
    if (pcpce == nullptr)
    {
        return E_INVALIDARG;
    }
    return pcpce->QueryInterface(IID_PPV_ARGS(&_pCredProvCredentialEvents));
}

HRESULT CSampleCredential::UnAdvise()
{
    if (_pCredProvCredentialEvents != nullptr)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }
    return S_OK;
}

HRESULT CSampleCredential::SetSelected(_Out_ BOOL *pbAutoLogon)
{
    *pbAutoLogon = (_fAutoLogonReady || _fProbeContinuePending) ? TRUE : FALSE;
    DebugLogFmt(L"CSampleCredential::SetSelected(autoLogon=%d)", *pbAutoLogon ? 1 : 0);
    return S_OK;
}

HRESULT CSampleCredential::SetDeselected()
{
    _ClearPasswordField(true);
    if (!_fAutoLogonReady)
    {
        _ClearPendingAutoLogon();
    }
    if (!_fProbeContinuePending)
    {
        _ClearProbeState();
        if (_attemptMode == AuthAttemptMode::SilentProbe)
        {
            _attemptMode = AuthAttemptMode::None;
            _attemptSlot = 0;
        }
    }
    if (_fContextualRecoveryActive)
    {
        _ClearContextualRecovery(true);
    }
    return S_OK;
}

HRESULT CSampleCredential::GetFieldState(
    DWORD dwFieldID,
    _Out_ CREDENTIAL_PROVIDER_FIELD_STATE *pcpfs,
    _Out_ CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE *pcpfis)
{
    HRESULT hr;

    if (dwFieldID < ARRAYSIZE(_rgFieldStatePairs))
    {
        *pcpfs = _rgFieldStatePairs[dwFieldID].cpfs;
        *pcpfis = _rgFieldStatePairs[dwFieldID].cpfis;
        hr = S_OK;
    }
    else
    {
        hr = E_INVALIDARG;
    }
    return hr;
}

HRESULT CSampleCredential::GetStringValue(DWORD dwFieldID, _Outptr_result_nullonfailure_ PWSTR *ppwsz)
{
    HRESULT hr;
    *ppwsz = nullptr;

    if (dwFieldID < ARRAYSIZE(_rgCredProvFieldDescriptors) && _rgFieldStrings[dwFieldID] != nullptr)
    {
        hr = SHStrDupW(_rgFieldStrings[dwFieldID], ppwsz);
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

HRESULT CSampleCredential::GetBitmapValue(DWORD dwFieldID, _Outptr_result_nullonfailure_ HBITMAP *phbmp)
{
    HRESULT hr;
    *phbmp = nullptr;

    if (SFI_TILEIMAGE == dwFieldID)
    {
        HBITMAP hbmpSrc = static_cast<HBITMAP>(LoadImageW(
            HINST_THISDLL,
            MAKEINTRESOURCEW(IDB_TILE_IMAGE),
            IMAGE_BITMAP,
            0,
            0,
            LR_CREATEDIBSECTION));

        if (hbmpSrc != nullptr)
        {
            DIBSECTION ds = {};
            if (GetObjectW(hbmpSrc, sizeof(ds), &ds) == sizeof(ds) &&
                ds.dsBm.bmBitsPixel == 32 &&
                ds.dsBm.bmBits != nullptr)
            {
                BITMAPV5HEADER bmh = {};
                bmh.bV5Size        = sizeof(BITMAPV5HEADER);
                bmh.bV5Width       = ds.dsBm.bmWidth;
                bmh.bV5Height      = ds.dsBm.bmHeight;
                bmh.bV5Planes      = 1;
                bmh.bV5BitCount    = 32;
                bmh.bV5Compression = BI_BITFIELDS;
                bmh.bV5RedMask     = 0x00FF0000;
                bmh.bV5GreenMask   = 0x0000FF00;
                bmh.bV5BlueMask    = 0x000000FF;
                bmh.bV5AlphaMask   = 0xFF000000;
                bmh.bV5CSType      = LCS_sRGB;

                void *pBits = nullptr;
                HDC hdc = GetDC(nullptr);
                HBITMAP hbmpV5 = CreateDIBSection(
                    hdc,
                    reinterpret_cast<const BITMAPINFO *>(&bmh),
                    DIB_RGB_COLORS,
                    &pBits,
                    nullptr,
                    0);
                if (hdc != nullptr)
                {
                    ReleaseDC(nullptr, hdc);
                }

                if (hbmpV5 != nullptr && pBits != nullptr)
                {
                    LONG absH = (ds.dsBm.bmHeight < 0) ? -ds.dsBm.bmHeight : ds.dsBm.bmHeight;
                    CopyMemory(pBits, ds.dsBm.bmBits, static_cast<size_t>(ds.dsBm.bmWidthBytes) * absH);
                    DeleteObject(hbmpSrc);
                    *phbmp = hbmpV5;
                    return S_OK;
                }
            }

            hr = S_OK;
            *phbmp = hbmpSrc;
        }
        else
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            DebugLogFmt(L"CSampleCredential::GetBitmapValue failed hr=0x%08lX", static_cast<unsigned long>(hr));
        }
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

HRESULT CSampleCredential::GetSubmitButtonValue(DWORD dwFieldID, _Out_ DWORD *pdwAdjacentTo)
{
    HRESULT hr;

    if (SFI_SUBMIT_BUTTON == dwFieldID)
    {
        *pdwAdjacentTo = SFI_PASSWORD;
        hr = S_OK;
    }
    else
    {
        hr = E_INVALIDARG;
    }
    return hr;
}

HRESULT CSampleCredential::SetStringValue(DWORD dwFieldID, _In_ PCWSTR pwz)
{
    HRESULT hr;

    if (dwFieldID < ARRAYSIZE(_rgCredProvFieldDescriptors) &&
        CPFT_PASSWORD_TEXT == _rgCredProvFieldDescriptors[dwFieldID].cpft &&
        pwz != nullptr)
    {
        PWSTR *ppwszStored = &_rgFieldStrings[dwFieldID];
        if (*ppwszStored != nullptr)
        {
            size_t lenOld = wcslen(*ppwszStored);
            SecureZeroMemory(*ppwszStored, lenOld * sizeof(wchar_t));
            CoTaskMemFree(*ppwszStored);
            *ppwszStored = nullptr;
        }
        hr = SHStrDupW(pwz, ppwszStored);

        // Quick PIN auto-logon check on exact length match ONLY.
        // Disabled while in Contextual Recovery mode or when PinNeedsResync == 1.
        if (SUCCEEDED(hr) && _pProvider != nullptr &&
            !_fAutoLogonReady && !_fProbeContinuePending && !_fContextualRecoveryActive)
        {
            size_t lenTyped = wcslen(pwz);
            if (lenTyped > 0 && (lenTyped == _slot1PinLen || lenTyped == _slot2PinLen))
            {
                PinVault::LockoutState st = PinVault::LoadAndEnforceLockoutState();
                DWORD remBackoff = PinVault::ComputeRemainingBackoffSeconds(st);

                if (!st.lockedOut && remBackoff == 0)
                {
                    std::wstring dom, usr;
                    PinVault::SecureWString realPwd;
                    int matchedSlot = PinVault::TryMatchAnySlotPin(pwz, dom, usr, realPwd);
                    if (matchedSlot != 0)
                    {
                        _pendingSlot = matchedSlot;
                        _pendingDomain = dom;
                        _pendingUsername = usr;
                        _pendingRealPassword.value = realPwd.value;
                        _fAutoLogonReady = true;
                        realPwd.Clear();

                        DebugLogFmt(L"SetStringValue: Quick PIN matched Slot%d -> triggering auto-logon", matchedSlot);
                        _pProvider->TriggerAutoLogon();
                    }
                }
            }
        }
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

HRESULT CSampleCredential::GetCheckboxValue(DWORD /*dwFieldID*/, _Out_ BOOL *pbChecked, _Outptr_result_nullonfailure_ PWSTR *ppwszLabel)
{
    *pbChecked = FALSE;
    *ppwszLabel = nullptr;
    return E_NOTIMPL;
}

HRESULT CSampleCredential::SetCheckboxValue(DWORD /*dwFieldID*/, BOOL /*bChecked*/)
{
    return E_NOTIMPL;
}

HRESULT CSampleCredential::GetComboBoxValueCount(DWORD /*dwFieldID*/, _Out_ DWORD *pcItems, _Deref_out_range_(<, *pcItems) _Out_ DWORD *pdwSelectedItem)
{
    *pcItems = 0;
    *pdwSelectedItem = 0;
    return E_NOTIMPL;
}

HRESULT CSampleCredential::GetComboBoxValueAt(DWORD /*dwFieldID*/, DWORD /*dwItem*/, _Outptr_result_nullonfailure_ PWSTR *ppwszItem)
{
    *ppwszItem = nullptr;
    return E_NOTIMPL;
}

HRESULT CSampleCredential::SetComboBoxSelectedValue(DWORD /*dwFieldID*/, DWORD /*dwSelectedItem*/)
{
    return E_NOTIMPL;
}

HRESULT CSampleCredential::CommandLinkClicked(DWORD /*dwFieldID*/)
{
    return E_NOTIMPL;
}

HRESULT CSampleCredential::_PackAndFinalizeCredential(
    _In_ PCWSTR pwzTargetDomain,
    _In_ PCWSTR pwzTargetUser,
    _In_ PCWSTR pwzSecretPassword,
    _Out_ CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *pcpgsr,
    _Out_ CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *pcpcs)
{
    wchar_t szResolvedDomain[MAX_COMPUTERNAME_LENGTH + 1] = {};
    PCWSTR pwzEffectiveDomain = pwzTargetDomain;
    if (wcscmp(pwzTargetDomain, L".") == 0)
    {
        DWORD cchComp = ARRAYSIZE(szResolvedDomain);
        if (GetComputerNameW(szResolvedDomain, &cchComp) && cchComp > 0)
        {
            pwzEffectiveDomain = szResolvedDomain;
        }
    }

    PWSTR pwzProtectedPassword = nullptr;
    HRESULT hr = ProtectIfNecessaryAndCopyPassword(pwzSecretPassword, _cpus, &pwzProtectedPassword);
    if (SUCCEEDED(hr))
    {
        PWSTR pszDomainCopy = nullptr;
        PWSTR pszUserCopy = nullptr;

        hr = SHStrDupW(pwzEffectiveDomain, &pszDomainCopy);
        if (SUCCEEDED(hr))
        {
            hr = SHStrDupW(pwzTargetUser, &pszUserCopy);
        }

        if (SUCCEEDED(hr))
        {
            KERB_INTERACTIVE_UNLOCK_LOGON kiul;
            hr = KerbInteractiveUnlockLogonInit(pszDomainCopy, pszUserCopy, pwzProtectedPassword, _cpus, &kiul);
            if (SUCCEEDED(hr))
            {
                hr = KerbInteractiveUnlockLogonPack(kiul, &pcpcs->rgbSerialization, &pcpcs->cbSerialization);
                if (SUCCEEDED(hr))
                {
                    ULONG ulAuthPackage = 0;
                    hr = RetrieveNegotiateAuthPackage(&ulAuthPackage);
                    if (SUCCEEDED(hr))
                    {
                        pcpcs->ulAuthenticationPackage = ulAuthPackage;
                        pcpcs->clsidCredentialProvider = CLSID_CSample;
                        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
                        DebugLogFmt(L"PackAndFinalize: packed ok (domain=%s, user=%s, cb=%lu)",
                            pszDomainCopy, pszUserCopy, pcpcs->cbSerialization);
                    }
                    else
                    {
                        CoTaskMemFree(pcpcs->rgbSerialization);
                        pcpcs->rgbSerialization = nullptr;
                        pcpcs->cbSerialization = 0;
                    }
                }
            }
        }

        CoTaskMemFree(pszDomainCopy);
        CoTaskMemFree(pszUserCopy);

        if (pwzProtectedPassword != nullptr)
        {
            size_t lenProt = wcslen(pwzProtectedPassword);
            SecureZeroMemory(pwzProtectedPassword, lenProt * sizeof(wchar_t));
            CoTaskMemFree(pwzProtectedPassword);
        }
    }

    return hr;
}

HRESULT CSampleCredential::GetSerialization(
    _Out_ CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *pcpgsr,
    _Out_ CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *pcpcs,
    _Outptr_result_maybenull_ PWSTR *ppwszOptionalStatusText,
    _Out_ CREDENTIAL_PROVIDER_STATUS_ICON *pcpsiOptionalStatusIcon)
{
    HRESULT hr = S_OK;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    *ppwszOptionalStatusText = nullptr;
    *pcpsiOptionalStatusIcon = CPSI_NONE;
    ZeroMemory(pcpcs, sizeof(*pcpcs));

    // Refresh recovery mode dynamically in case admin updated Registry
    _recoveryMode = PinVault::LoadRecoveryMode();

    DebugLogFmt(L"CSampleCredential::GetSerialization(cpus=%d, mode=%s, autoReady=%d, probeCont=%d, ctxRec=%d)",
        static_cast<int>(_cpus), PinVault::RecoveryModeToString(_recoveryMode),
        _fAutoLogonReady ? 1 : 0, _fProbeContinuePending ? 1 : 0, _fContextualRecoveryActive ? 1 : 0);

    // Path A1: Continuing Silent Fallback probe on next slot (triggered from ReportResult)
    if (_fProbeContinuePending)
    {
        _fProbeContinuePending = false;
        if (_probeIndex >= 0 && _probeIndex < _probeCount && !_probePassword.value.empty())
        {
            int nextSlot = _probeSlots[_probeIndex];
            std::wstring dom, usr;
            if (_ResolveSlotAccount(nextSlot, dom, usr))
            {
                _attemptMode = AuthAttemptMode::SilentProbe;
                _attemptSlot = nextSlot;
                DebugLogFmt(L"GetSerialization: SilentProbe continuing on Slot%d", nextSlot);
                hr = _PackAndFinalizeCredential(dom.c_str(), usr.c_str(), _probePassword.value.c_str(), pcpgsr, pcpcs);
                if (FAILED(hr))
                {
                    _ClearProbeState();
                    _attemptMode = AuthAttemptMode::None;
                    _attemptSlot = 0;
                }
                return hr;
            }
        }
        _ClearProbeState();
        _attemptMode = AuthAttemptMode::None;
        _attemptSlot = 0;
        return S_OK;
    }

    // Path A2: Pending Quick PIN Auto-Logon (triggered from SetStringValue)
    if (_fAutoLogonReady)
    {
        std::wstring dom = _pendingDomain;
        std::wstring usr = _pendingUsername;
        PinVault::SecureWString realPwd;
        realPwd.value = _pendingRealPassword.value;
        int slot = _pendingSlot;

        _ClearPendingAutoLogon();
        _ClearPasswordField(false);

        PinVault::LockoutState st = PinVault::LoadAndEnforceLockoutState();
        DWORD remBackoff = PinVault::ComputeRemainingBackoffSeconds(st);
        PinVault::SlotMetadata meta;
        bool resyncRequired = (PinVault::LoadSlotMetadata(slot, meta) && meta.pinNeedsResync);

        if (st.lockedOut || remBackoff > 0 || resyncRequired)
        {
            realPwd.Clear();
            DualLoginAudit::WriteAuditEvent(
                resyncRequired ? L"PIN_AUTOLOGON_SKIPPED_RESYNC" : L"PIN_AUTOLOGON_BLOCKED",
                (slot == 1) ? L"Slot1" : L"Slot2",
                st.failCount, st.lockedOut, remBackoff);
            SHStrDupW(
                resyncRequired
                    ? L"PIN c\u1EA7n \u0111\u1ED3ng b\u1ED9 l\u1EA1i. Nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7 v\u00E0 m\u1EDF DualLoginCP - Update Password & PIN."
                    : L"PIN \u0111ang b\u1ECB kh\u00F3a. Vui l\u00F2ng nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7.",
                ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        _attemptMode = AuthAttemptMode::PinAutoLogon;
        _attemptSlot = slot;
        hr = _PackAndFinalizeCredential(dom.c_str(), usr.c_str(), realPwd.value.c_str(), pcpgsr, pcpcs);
        realPwd.Clear();
        if (FAILED(hr))
        {
            _attemptMode = AuthAttemptMode::None;
            _attemptSlot = 0;
        }
        // NOTE: ResetLockoutState is strictly deferred to ReportResult(STATUS_SUCCESS)
        return hr;
    }

    // Path B: User actively submitted via Enter / Submit button
    _ClearProbeState();
    _attemptMode = AuthAttemptMode::None;
    _attemptSlot = 0;

    PCWSTR pwzPassword = _rgFieldStrings[SFI_PASSWORD];
    if (pwzPassword == nullptr || pwzPassword[0] == L'\0')
    {
        DebugLog(L"GetSerialization: empty input rejected");
        SHStrDupW(L"Vui l\u00F2ng nh\u1EADp m\u1EADt kh\u1EA9u", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    // Path B0: Contextual Recovery (Method 2 & Hybrid) - locked to specific account
    if (_fContextualRecoveryActive && (_recoverySlot == 1 || _recoverySlot == 2) &&
        !_recoveryDomain.empty() && !_recoveryUsername.empty())
    {
        _probePassword.value = pwzPassword;
        _attemptMode = AuthAttemptMode::ContextualRecovery;
        _attemptSlot = _recoverySlot;
        _ClearPasswordField(false);

        DebugLogFmt(L"GetSerialization: ContextualRecovery submitting new password for Slot%d (%s)",
            _recoverySlot, _recoveryUsername.c_str());

        hr = _PackAndFinalizeCredential(
            _recoveryDomain.c_str(),
            _recoveryUsername.c_str(),
            _probePassword.value.c_str(),
            pcpgsr,
            pcpcs);
        if (FAILED(hr))
        {
            _probePassword.Clear();
            _attemptMode = AuthAttemptMode::None;
            _attemptSlot = 0;
        }
        return hr;
    }

    PinVault::LockoutState st = PinVault::LoadAndEnforceLockoutState();
    DWORD remBackoff = PinVault::ComputeRemainingBackoffSeconds(st);

    // 1. Check known Full Password hashes FIRST (always allowed even during lockout/backoff)
    BYTE inputHash[DUAL_LOGIN_SHA256_LEN] = {};
    hr = ComputeSha256Utf16Le(pwzPassword, inputHash);
    if (FAILED(hr))
    {
        SecureZeroMemory(inputHash, sizeof(inputHash));
        return hr;
    }

    int matchedSlot = 0;
    std::wstring matchedDomain;
    std::wstring matchedUser;
    bool fullMatched = _TryMatchFullPassword(inputHash, matchedSlot, matchedDomain, matchedUser);
    SecureZeroMemory(inputHash, sizeof(inputHash));

    if (fullMatched)
    {
        _attemptMode = AuthAttemptMode::FullPasswordMatch;
        _attemptSlot = matchedSlot;
        hr = _PackAndFinalizeCredential(matchedDomain.c_str(), matchedUser.c_str(), pwzPassword, pcpgsr, pcpcs);
        _ClearPasswordField(false);
        if (FAILED(hr))
        {
            _attemptMode = AuthAttemptMode::None;
            _attemptSlot = 0;
        }
        // NOTE: ResetLockoutState is strictly deferred to ReportResult(STATUS_SUCCESS)
        return hr;
    }

    // 2. If PIN is locked out -> do not allow PIN or silent probing
    if (st.lockedOut)
    {
        _ClearPasswordField(true);
        DualLoginAudit::WriteAuditEvent(L"AUTH_BLOCKED_PIN_LOCKED", L"NONE", st.failCount, true, 0);
        SHStrDupW(
            L"PIN \u0111ang b\u1ECB kh\u00F3a. Vui l\u00F2ng nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7 \u0111\u1EC3 m\u1EDF kh\u00F3a.",
            ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    // 3. If currently in exponential backoff wait -> reject without probing
    if (remBackoff > 0)
    {
        _ClearPasswordField(true);
        DualLoginAudit::WriteAuditEvent(L"AUTH_BLOCKED_BACKOFF", L"NONE", st.failCount, false, remBackoff);
        wchar_t szWaitMsg[160];
        StringCchPrintfW(
            szWaitMsg,
            ARRAYSIZE(szWaitMsg),
            L"Vui l\u00F2ng ch\u1EDD %lu gi\u00E2y r\u1ED3i th\u1EED l\u1EA1i (ho\u1EB7c nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7).",
            remBackoff);
        SHStrDupW(szWaitMsg, ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    // 4. Fallback: if user pressed Enter with a valid active Quick PIN (skips PinNeedsResync slots)
    {
        std::wstring pinDom, pinUsr;
        PinVault::SecureWString realPwd;
        int pinSlot = PinVault::TryMatchAnySlotPin(pwzPassword, pinDom, pinUsr, realPwd);
        if (pinSlot != 0)
        {
            _attemptMode = AuthAttemptMode::PinAutoLogon;
            _attemptSlot = pinSlot;
            hr = _PackAndFinalizeCredential(pinDom.c_str(), pinUsr.c_str(), realPwd.value.c_str(), pcpgsr, pcpcs);
            realPwd.Clear();
            _ClearPasswordField(false);
            if (FAILED(hr))
            {
                _attemptMode = AuthAttemptMode::None;
                _attemptSlot = 0;
            }
            // NOTE: ResetLockoutState is strictly deferred to ReportResult(STATUS_SUCCESS)
            return hr;
        }
    }

    // 5. Silent Fallback & Auto-Sync (enabled in SilentFallback and Hybrid modes only):
    //    Input did not match stored hashes or active PINs, and we are not blocked.
    //    Probe up to 2 configured slots via LogonUI (prioritizing LastSuccessSlot).
    if (_recoveryMode == PinVault::RecoveryMode::SilentFallback ||
        _recoveryMode == PinVault::RecoveryMode::Hybrid)
    {
        int firstSlot  = (PinVault::GetLastSuccessSlot() == 2) ? 2 : 1;
        int secondSlot = (firstSlot == 2) ? 1 : 2;

        std::wstring domA, usrA, domB, usrB;
        _probeCount = 0;
        if (_ResolveSlotAccount(firstSlot, domA, usrA))
        {
            _probeSlots[_probeCount++] = firstSlot;
        }
        if (_ResolveSlotAccount(secondSlot, domB, usrB))
        {
            _probeSlots[_probeCount++] = secondSlot;
        }

        if (_probeCount > 0)
        {
            _probePassword.value = pwzPassword;
            _probeIndex = 0;
            _fProbeContinuePending = false;
            _attemptMode = AuthAttemptMode::SilentProbe;
            _attemptSlot = _probeSlots[0];
            _ClearPasswordField(false);

            std::wstring probeDom, probeUsr;
            _ResolveSlotAccount(_attemptSlot, probeDom, probeUsr);
            DebugLogFmt(L"GetSerialization: starting SilentProbe on Slot%d (total=%d)", _attemptSlot, _probeCount);

            hr = _PackAndFinalizeCredential(probeDom.c_str(), probeUsr.c_str(), _probePassword.value.c_str(), pcpgsr, pcpcs);
            if (FAILED(hr))
            {
                _ClearProbeState();
                _attemptMode = AuthAttemptMode::None;
                _attemptSlot = 0;
            }
            return hr;
        }
    }

    // 6. No match (or ContextualRecovery-only mode / no slots configured): record failed attempt
    DWORD backoffSec = 0;
    PinVault::LockoutState newSt = PinVault::RecordFailedAttempt(&backoffSec);
    _ClearPasswordField(true);
    wchar_t szErrMsg[192];
    if (newSt.lockedOut)
    {
        StringCchPrintfW(szErrMsg, ARRAYSIZE(szErrMsg),
            L"Sai %lu l\u1EA7n! PIN \u0111\u00E3 b\u1ECB kh\u00F3a. Vui l\u00F2ng nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7.",
            newSt.failCount);
    }
    else
    {
        StringCchPrintfW(szErrMsg, ARRAYSIZE(szErrMsg),
            L"M\u1EADt kh\u1EA9u kh\u00F4ng \u0111\u00FAng (l\u1EA7n %lu/%lu). Ch\u1EDD %lu gi\u00E2y \u0111\u1EC3 th\u1EED l\u1EA1i.",
            newSt.failCount, PinVault::kMaxFailCount, backoffSec);
    }
    SHStrDupW(szErrMsg, ppwszOptionalStatusText);
    *pcpsiOptionalStatusIcon = CPSI_ERROR;
    return S_OK;
}

HRESULT CSampleCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS ntsSubstatus,
    _Outptr_result_maybenull_ PWSTR *ppwszOptionalStatusText,
    _Out_ CREDENTIAL_PROVIDER_STATUS_ICON *pcpsiOptionalStatusIcon)
{
    *ppwszOptionalStatusText = nullptr;
    *pcpsiOptionalStatusIcon = CPSI_NONE;

    DebugLogFmt(L"CSampleCredential::ReportResult(status=0x%08lX, substatus=0x%08lX, mode=%d, slot=%d)",
        static_cast<unsigned long>(ntsStatus), static_cast<unsigned long>(ntsSubstatus),
        static_cast<int>(_attemptMode), _attemptSlot);

    const AuthAttemptMode mode = _attemptMode;
    const int slot = _attemptSlot;
    PCWSTR slotLabel = (slot == 1) ? L"Slot1" : ((slot == 2) ? L"Slot2" : L"NONE");

    // ---- SUCCESS PATH: Windows LSA verified the credentials and granted logon ----
    // ResetLockoutState is ONLY called here when ntsStatus == STATUS_SUCCESS.
    if (ntsStatus == STATUS_SUCCESS)
    {
        if ((mode == AuthAttemptMode::SilentProbe || mode == AuthAttemptMode::ContextualRecovery) &&
            (slot == 1 || slot == 2) && !_probePassword.value.empty())
        {
            BYTE newHash[DUAL_LOGIN_SHA256_LEN] = {};
            HRESULT hrHash = ComputeSha256Utf16Le(_probePassword.value.c_str(), newHash);
            _ClearProbeState(); // Wipe plaintext password from RAM immediately
            _ClearContextualRecovery(true);

            if (SUCCEEDED(hrHash))
            {
                std::wstring dom, usr;
                if (_ResolveSlotAccount(slot, dom, usr))
                {
                    PinVault::UpdateSlotPasswordHashAndMarkResync(slot, dom.c_str(), usr.c_str(), newHash);
                    if (slot == 1) _slot1PinLen = 0;
                    if (slot == 2) _slot2PinLen = 0;
                    DualLoginAudit::WriteAuditEvent(
                        (mode == AuthAttemptMode::ContextualRecovery)
                            ? L"PASSWORD_CONTEXTUAL_SYNCED"
                            : L"PASSWORD_AUTO_SYNCED",
                        slotLabel, 0, false, 0);
                    DualLoginAudit::WriteAuditEvent(L"PIN_NEEDS_RESYNC_FLAGGED", slotLabel, 0, false, 0);
                }
            }
            SecureZeroMemory(newHash, sizeof(newHash));

            PinVault::ResetLockoutState(slotLabel, L"LOCKOUT_RESET_BY_PASSWORD");
            PinVault::SetLastSuccessSlot(slot);
        }
        else if (mode == AuthAttemptMode::FullPasswordMatch && (slot == 1 || slot == 2))
        {
            _ClearProbeState();
            _ClearContextualRecovery(true);
            PinVault::ResetLockoutState(slotLabel, L"LOCKOUT_RESET_BY_PASSWORD");
            PinVault::SetLastSuccessSlot(slot);
            DualLoginAudit::WriteAuditEvent(L"FULL_PASSWORD_LOGON_SUCCESS", slotLabel, 0, false, 0);

            PinVault::SlotMetadata meta;
            if (PinVault::LoadSlotMetadata(slot, meta) && meta.pinNeedsResync)
            {
                DualLoginAudit::WriteAuditEvent(L"PIN_RESYNC_REMINDER", slotLabel, 0, false, 0);
            }
        }
        else if (mode == AuthAttemptMode::PinAutoLogon && (slot == 1 || slot == 2))
        {
            _ClearProbeState();
            _ClearContextualRecovery(true);
            PinVault::ResetLockoutState(slotLabel, L"LOCKOUT_RESET_BY_PIN");
            PinVault::SetLastSuccessSlot(slot);
            DualLoginAudit::WriteAuditEvent(L"PIN_AUTO_LOGON_SUCCESS", slotLabel, 0, false, 0);
        }
        else
        {
            _ClearProbeState();
            _ClearContextualRecovery(true);
        }

        _attemptMode = AuthAttemptMode::None;
        _attemptSlot = 0;
        return S_OK;
    }

    // ---- FAILURE PATH ----

    // 1. Silent Fallback probe: try second slot silently on STATUS_LOGON_FAILURE
    if (mode == AuthAttemptMode::SilentProbe)
    {
        if (ntsStatus == STATUS_LOGON_FAILURE &&
            (_probeIndex + 1 < _probeCount) &&
            !_probePassword.value.empty() &&
            _pProvider != nullptr)
        {
            _probeIndex++;
            _attemptSlot = _probeSlots[_probeIndex];
            _fProbeContinuePending = true;
            DebugLogFmt(L"ReportResult: SilentProbe Slot%d failed -> auto-probing Slot%d", slot, _attemptSlot);
            _pProvider->TriggerAutoLogonAsync(50);
            return S_OK;
        }

        // Both slots failed (or non-password error): wipe RAM and increment fail_count ONCE
        _ClearProbeState();
        _attemptMode = AuthAttemptMode::None;
        _attemptSlot = 0;
        _ClearPasswordField(true);

        if (ntsStatus == STATUS_ACCOUNT_RESTRICTION && ntsSubstatus == STATUS_ACCOUNT_DISABLED)
        {
            SHStrDupW(L"T\u00E0i kho\u1EA3n \u0111\u00E3 b\u1ECB v\u00F4 hi\u1EC7u h\u00F3a.", ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_WARNING;
            return S_OK;
        }

        DWORD backoffSec = 0;
        PinVault::LockoutState newSt = PinVault::RecordFailedAttempt(&backoffSec);

        wchar_t szErrMsg[192];
        if (newSt.lockedOut)
        {
            StringCchPrintfW(szErrMsg, ARRAYSIZE(szErrMsg),
                L"Sai %lu l\u1EA7n! PIN \u0111\u00E3 b\u1ECB kh\u00F3a. Vui l\u00F2ng nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7.",
                newSt.failCount);
        }
        else
        {
            StringCchPrintfW(szErrMsg, ARRAYSIZE(szErrMsg),
                L"M\u1EADt kh\u1EA9u kh\u00F4ng \u0111\u00FAng (l\u1EA7n %lu/%lu). Ch\u1EDD %lu gi\u00E2y \u0111\u1EC3 th\u1EED l\u1EA1i.",
                newSt.failCount, PinVault::kMaxFailCount, backoffSec);
        }
        SHStrDupW(szErrMsg, ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    // 2. Contextual Recovery attempt failed at Windows LSA
    if (mode == AuthAttemptMode::ContextualRecovery)
    {
        _probePassword.Clear();
        _ClearPasswordField(true);
        _attemptMode = AuthAttemptMode::None;
        _attemptSlot = 0;

        if (ntsStatus == STATUS_ACCOUNT_RESTRICTION && ntsSubstatus == STATUS_ACCOUNT_DISABLED)
        {
            _ClearContextualRecovery(true);
            SHStrDupW(L"T\u00E0i kho\u1EA3n \u0111\u00E3 b\u1ECB v\u00F4 hi\u1EC7u h\u00F3a.", ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_WARNING;
            return S_OK;
        }

        DWORD backoffSec = 0;
        PinVault::LockoutState newSt = PinVault::RecordFailedAttempt(&backoffSec);

        wchar_t szErrMsg[256];
        StringCchPrintfW(
            szErrMsg,
            ARRAYSIZE(szErrMsg),
            L"M\u1EADt kh\u1EA9u m\u1EDBi c\u1EE7a %s ch\u01B0a \u0111\u00FAng (l\u1EA7n %lu/%lu). Vui l\u00F2ng nh\u1EADp l\u1EA1i \u0111\u1EC3 \u0111\u1ED3ng b\u1ED9.",
            _recoveryUsername.c_str(),
            newSt.failCount,
            PinVault::kMaxFailCount);
        SHStrDupW(szErrMsg, ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    // 3. Quick PIN failed at Windows LSA (e.g. Windows password changed while PIN still held old password)
    if (mode == AuthAttemptMode::PinAutoLogon)
    {
        _ClearPendingAutoLogon();
        _ClearProbeState();
        _ClearPasswordField(true);
        _attemptMode = AuthAttemptMode::None;
        _attemptSlot = 0;

        if (ntsStatus == STATUS_LOGON_FAILURE && (slot == 1 || slot == 2))
        {
            PinVault::MarkSlotPinNeedsResync(slot);
            if (slot == 1) _slot1PinLen = 0;
            if (slot == 2) _slot2PinLen = 0;
            DualLoginAudit::WriteAuditEvent(L"PIN_STALE_MARKED_NEEDS_RESYNC", slotLabel, 0, false, 0);

            // In ContextualRecovery or Hybrid mode, lock context right away so user can type new password
            if (_recoveryMode == PinVault::RecoveryMode::ContextualRecovery ||
                _recoveryMode == PinVault::RecoveryMode::Hybrid)
            {
                std::wstring dom, usr;
                if (_ResolveSlotAccount(slot, dom, usr))
                {
                    _fContextualRecoveryActive = true;
                    _recoverySlot = slot;
                    _recoveryDomain = dom;
                    _recoveryUsername = usr;

                    wchar_t szPrompt[256];
                    StringCchPrintfW(
                        szPrompt,
                        ARRAYSIZE(szPrompt),
                        L"M\u1EADt kh\u1EA9u c\u1EE7a %s \u0111\u00E3 thay \u0111\u1ED5i. Nh\u1EADp m\u1EADt kh\u1EA9u m\u1EDBi \u0111\u1EC3 \u0111\u1ED3ng b\u1ED9",
                        usr.c_str());
                    _SetTileTitle(szPrompt, true);
                    SHStrDupW(szPrompt, ppwszOptionalStatusText);
                    *pcpsiOptionalStatusIcon = CPSI_WARNING;
                    return S_OK;
                }
            }

            SHStrDupW(
                L"M\u1EADt kh\u1EA9u Windows \u0111\u00E3 \u0111\u1ED5i. H\u00E3y nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7 m\u1EDBi \u0111\u1EC3 \u0111\u1ED3ng b\u1ED9.",
                ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_WARNING;
            return S_OK;
        }
    }

    // 4. FullPasswordMatch failed at Windows LSA (user typed old password after changing Windows password)
    _ClearPendingAutoLogon();
    _ClearProbeState();
    _ClearPasswordField(true);
    _attemptMode = AuthAttemptMode::None;
    _attemptSlot = 0;

    if (ntsStatus == STATUS_ACCOUNT_RESTRICTION && ntsSubstatus == STATUS_ACCOUNT_DISABLED)
    {
        SHStrDupW(L"T\u00E0i kho\u1EA3n \u0111\u00E3 b\u1ECB v\u00F4 hi\u1EC7u h\u00F3a.", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    if (ntsStatus == STATUS_LOGON_FAILURE)
    {
        // Method 2 (ContextualRecovery) & Hybrid:
        // Old password matched stored hash -> we know the exact account!
        // Lock context and prompt right at the input box without penalizing backoff.
        if (mode == AuthAttemptMode::FullPasswordMatch &&
            (slot == 1 || slot == 2) &&
            (_recoveryMode == PinVault::RecoveryMode::ContextualRecovery ||
             _recoveryMode == PinVault::RecoveryMode::Hybrid))
        {
            std::wstring dom, usr;
            if (_ResolveSlotAccount(slot, dom, usr))
            {
                _fContextualRecoveryActive = true;
                _recoverySlot = slot;
                _recoveryDomain = dom;
                _recoveryUsername = usr;

                DualLoginAudit::WriteAuditEvent(L"CONTEXTUAL_RECOVERY_TRIGGERED", slotLabel, 0, false, 0);

                wchar_t szPrompt[256];
                StringCchPrintfW(
                    szPrompt,
                    ARRAYSIZE(szPrompt),
                    L"M\u1EADt kh\u1EA9u c\u1EE7a %s \u0111\u00E3 thay \u0111\u1ED5i. Nh\u1EADp m\u1EADt kh\u1EA9u m\u1EDBi \u0111\u1EC3 \u0111\u1ED3ng b\u1ED9",
                    usr.c_str());
                _SetTileTitle(szPrompt, true);
                SHStrDupW(szPrompt, ppwszOptionalStatusText);
                *pcpsiOptionalStatusIcon = CPSI_WARNING;
                return S_OK;
            }
        }

        // SilentFallback-only mode: do not lock context; record failed attempt
        DWORD backoffSec = 0;
        PinVault::LockoutState newSt = PinVault::RecordFailedAttempt(&backoffSec);
        wchar_t szErrMsg[192];
        if (newSt.lockedOut)
        {
            StringCchPrintfW(szErrMsg, ARRAYSIZE(szErrMsg),
                L"M\u1EADt kh\u1EA9u c\u0169 kh\u00F4ng kh\u1EDBp Windows (sai %lu l\u1EA7n). H\u00E3y nh\u1EADp m\u1EADt kh\u1EA9u \u0111\u1EA7y \u0111\u1EE7 m\u1EDBi.",
                newSt.failCount);
        }
        else
        {
            StringCchPrintfW(szErrMsg, ARRAYSIZE(szErrMsg),
                L"M\u1EADt kh\u1EA9u kh\u00F4ng \u0111\u00FAng ho\u1EB7c \u0111\u00E3 \u0111\u1ED5i (l\u1EA7n %lu/%lu). Ch\u1EDD %lu gi\u00E2y r\u1ED3i nh\u1EADp m\u1EADt kh\u1EA9u m\u1EDBi.",
                newSt.failCount, PinVault::kMaxFailCount, backoffSec);
        }
        SHStrDupW(szErrMsg, ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }

    return S_OK;
}

HRESULT CSampleCredential::GetUserSid(_Outptr_result_nullonfailure_ PWSTR *ppszSid)
{
    *ppszSid = nullptr;
    return S_FALSE;
}

HRESULT CSampleCredential::GetBitmapBufferValue(
    _In_ DWORD dwFieldID,
    _Out_ DWORD *pImageBufferSize,
    _Outptr_result_bytebuffer_(*pImageBufferSize) BYTE **ppImageBuffer)
{
    *pImageBufferSize = 0;
    *ppImageBuffer = nullptr;

    if (dwFieldID != SFI_TILEIMAGE)
    {
        return E_INVALIDARG;
    }

    HRSRC hResInfo = FindResourceW(HINST_THISDLL, MAKEINTRESOURCEW(IDB_TILE_PNG), RT_RCDATA);
    if (hResInfo == nullptr)
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    DWORD cbRes = SizeofResource(HINST_THISDLL, hResInfo);
    HGLOBAL hResData = LoadResource(HINST_THISDLL, hResInfo);
    const void *pResBytes = (hResData != nullptr) ? LockResource(hResData) : nullptr;

    if (cbRes == 0 || pResBytes == nullptr)
    {
        return E_FAIL;
    }

    BYTE *pOut = static_cast<BYTE *>(CoTaskMemAlloc(cbRes));
    if (pOut == nullptr)
    {
        return E_OUTOFMEMORY;
    }

    CopyMemory(pOut, pResBytes, cbRes);
    *pImageBufferSize = cbRes;
    *ppImageBuffer = pOut;

    return S_OK;
}

HRESULT CSampleCredential::GetFieldOptions(
    DWORD dwFieldID,
    _Out_ CREDENTIAL_PROVIDER_CREDENTIAL_FIELD_OPTIONS *pcpcfo)
{
    *pcpcfo = CPCFO_NONE;

    if (dwFieldID == SFI_PASSWORD)
    {
        *pcpcfo = CPCFO_ENABLE_PASSWORD_REVEAL;
    }
    else if (dwFieldID == SFI_TILEIMAGE)
    {
        *pcpcfo = CPCFO_ENABLE_TOUCH_KEYBOARD_AUTO_INVOKE;
    }

    return S_OK;
}
