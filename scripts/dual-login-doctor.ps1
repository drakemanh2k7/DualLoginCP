<#
.SYNOPSIS
    DualLoginCP - Read-only Pre-Reboot Health Check (Doctor).
.DESCRIPTION
    Inspects DualLoginCP installation integrity without modifying Registry or system files:
      - DualLoginCP.dll presence in System32
      - Provider, Filter, and CLSID Registry registrations
      - DualLoginPinTool.exe --status / --status-json (RecoveryMode, Slot 1/2, TPM 2.0 vs DPAPI fallback)
      - Microsoft Account Windows Hello sign-in reminder
      - BitLocker status & 48-digit Recovery Key reminder
      - WinPE rescue script presence
#>
param(
    [string]$ToolPath
)

$ErrorActionPreference = "Continue"

$passCount = 0
$warnCount = 0
$failCount = 0

function Write-Ok([string]$text)   { $script:passCount++; Write-Host "  [OK]   $text" -ForegroundColor Green }
function Write-Warn([string]$text) { $script:warnCount++; Write-Host "  [WARN] $text" -ForegroundColor Yellow }
function Write-Fail([string]$text) { $script:failCount++; Write-Host "  [FAIL] $text" -ForegroundColor Red }
function Write-Info([string]$text) { Write-Host "  [INFO] $text" -ForegroundColor Cyan }

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  DualLoginCP Doctor - Read-Only Pre-Reboot Health Check" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# 0. Privilege check (read-only; Admin recommended to read protected HKLM\SOFTWARE\DualLoginCP)
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    Write-Ok "Running with Administrator privileges (full read-only diagnostics enabled)."
} else {
    Write-Warn "Not running as Administrator. Re-run elevated so DualLoginPinTool.exe can read HKLM\SOFTWARE\DualLoginCP."
}

# 1. Check DualLoginCP.dll in System32
Write-Host ""
Write-Host "[1/6] Credential Provider Binary (System32)" -ForegroundColor White
$dllPath = Join-Path $env:SystemRoot "System32\DualLoginCP.dll"
if (Test-Path $dllPath) {
    $dllItem = Get-Item $dllPath
    $dllHash = (Get-FileHash -Path $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Ok "Found $dllPath ($($dllItem.Length) bytes)"
    Write-Info "SHA-256: $dllHash"
} else {
    Write-Fail "Missing $dllPath"
}

# 2. Check Provider, Filter, and CLSID Registry keys (read-only)
Write-Host ""
Write-Host "[2/6] Registry Registration (Read-Only)" -ForegroundColor White
$providerGuid = "{58fac9da-31e0-41c1-8b78-67f939c0b22b}"
$filterGuid   = "{a227867c-51f9-4087-9068-5777ba4c8371}"

$regChecks = @(
    @{ Name = "Credential Provider";       Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$providerGuid" },
    @{ Name = "Credential Provider Filter"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\$filterGuid" },
    @{ Name = "Provider CLSID InprocServer32"; Path = "HKLM:\SOFTWARE\Classes\CLSID\$providerGuid\InprocServer32" },
    @{ Name = "Filter CLSID InprocServer32";   Path = "HKLM:\SOFTWARE\Classes\CLSID\$filterGuid\InprocServer32" }
)

foreach ($rc in $regChecks) {
    if (Test-Path $rc.Path) {
        $val = (Get-ItemProperty -Path $rc.Path -ErrorAction SilentlyContinue).'(default)'
        Write-Ok "$($rc.Name) registered ($val)"
    } else {
        Write-Fail "$($rc.Name) key missing: $($rc.Path)"
    }
}

# 3. Locate and query DualLoginPinTool.exe (--status & --status-json)
Write-Host ""
Write-Host "[3/6] Vault, TPM 2.0, RecoveryMode & Slot Status" -ForegroundColor White
if (-not $ToolPath) {
    $candidates = @(
        (Join-Path $PSScriptRoot "DualLoginPinTool.exe"),
        (Join-Path $env:ProgramFiles "DualLoginCP\DualLoginPinTool.exe"),
        (Join-Path $PSScriptRoot "..\src\x64\Release\DualLoginPinTool.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            $ToolPath = (Resolve-Path $c).Path
            break
        }
    }
}

$hasMsa = $false
if ($ToolPath -and (Test-Path $ToolPath)) {
    Write-Ok "Found DualLoginPinTool.exe at $ToolPath"

    $statusText = & $ToolPath --status 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Info "DualLoginPinTool.exe --status output:"
        foreach ($line in $statusText) {
            Write-Host "         $line"
        }
    } else {
        Write-Warn "DualLoginPinTool.exe --status returned exit code $LASTEXITCODE."
    }

    $jsonRaw = & $ToolPath --status-json 2>$null
    if ($LASTEXITCODE -eq 0 -and $jsonRaw) {
        try {
            $st = ($jsonRaw -join "`n") | ConvertFrom-Json
            if ($st.recoveryMode) {
                Write-Ok "RecoveryMode = $($st.recoveryMode)"
            } else {
                Write-Warn "RecoveryMode is not set (defaults to Hybrid)."
            }

            $configuredSlots = 0
            foreach ($idx in @(1, 2)) {
                $slot = if ($idx -eq 1) { $st.slot1 } else { $st.slot2 }
                if ($slot -and $slot.configured) {
                    $configuredSlots++
                    $vaultMode = if ($slot.useTpm) { "TPM 2.0 + DPAPI (useTpm=1)" } else { "DPAPI Machine fallback (useTpm=0)" }
                    Write-Ok "Slot $idx configured: $($slot.domain)\$($slot.username) | PinLen=$($slot.pinLength) | $vaultMode"
                    if (-not $slot.useTpm) {
                        Write-Warn "Slot $idx is using DPAPI fallback (no TPM 2.0 key sealing active)."
                    }
                    if ($slot.pinNeedsResync) {
                        Write-Warn "Slot $idx has PinNeedsResync=1. Run 'DualLoginCP - Update Password & PIN' to resync Quick PIN."
                    }
                    if ($slot.domain -ieq "MicrosoftAccount") {
                        $hasMsa = $true
                    }
                } else {
                    Write-Warn "Slot $idx is NOT configured yet."
                }
            }
            if ($configuredSlots -eq 0) {
                Write-Fail "No account slots configured. Filter will pass through to default Windows logon until configured."
            }
        } catch {
            Write-Warn "Could not parse --status-json output: $($_.Exception.Message)"
        }
    }
} else {
    Write-Fail "DualLoginPinTool.exe not found."
}

# 4. Microsoft Account Windows Hello Check / Reminder
Write-Host ""
Write-Host "[4/6] Microsoft Account Sign-In Compatibility" -ForegroundColor White
if ($hasMsa) {
    Write-Warn "MicrosoftAccount slot detected!"
    Write-Info "Required on Windows 11: Settings -> Accounts -> Sign-in options -> turn OFF:"
    Write-Info "  'For improved security, only allow Windows Hello sign-in for Microsoft accounts on this device'"
} else {
    Write-Ok "No MicrosoftAccount slot detected (Local accounts only)."
}

# 5. BitLocker Status Check (Read-Only)
Write-Host ""
Write-Host "[5/6] BitLocker & Recovery Key Readiness (Read-Only)" -ForegroundColor White
$sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { "C:" }
try {
    $bdeOut = & manage-bde.exe -status $sysDrive 2>&1 | Out-String
    if ($bdeOut -match "Protection On" -or $bdeOut -match "Fully Encrypted" -or $bdeOut -match "Encryption in Progress") {
        Write-Warn "BitLocker / Device Encryption appears ACTIVE on $sysDrive."
        Write-Info "MANDATORY: Back up your 48-digit BitLocker Recovery Key externally before rebooting!"
    } elseif ($bdeOut -match "Protection Off" -and $bdeOut -match "Fully Decrypted") {
        Write-Ok "BitLocker is currently OFF on $sysDrive."
    } else {
        Write-Warn "Could not confirm BitLocker state on $sysDrive. If Device Encryption is enabled, back up your 48-digit Recovery Key before rebooting."
    }
} catch {
    Write-Warn "manage-bde.exe unavailable. If BitLocker is enabled, back up your 48-digit Recovery Key before rebooting."
}

# 6. WinPE Rescue Script & UAC Verification Reminder
Write-Host ""
Write-Host "[6/6] Offline Rescue & UAC Pre-Reboot Checklist" -ForegroundColor White
$rescueCandidates = @(
    (Join-Path $PSScriptRoot "uninstall_winpe.bat"),
    (Join-Path $env:ProgramFiles "DualLoginCP\uninstall_winpe.bat")
)
$rescueFound = $rescueCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($rescueFound) {
    Write-Ok "WinPE rescue script available: $rescueFound"
    Write-Info "Copy uninstall_winpe.bat onto a rescue USB drive before rebooting."
} else {
    Write-Warn "uninstall_winpe.bat not found locally. Download DualLoginCP-WinPE-Rescue ZIP onto a rescue USB."
}
Write-Info "Before rebooting, open Start -> cmd -> Run as administrator to confirm UAC renders normally."

# Summary
Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ("  Summary: {0} OK | {1} WARN | {2} FAIL" -f $passCount, $warnCount, $failCount) -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
if ($failCount -gt 0) {
    Write-Host "  Resolve [FAIL] items above before rebooting." -ForegroundColor Red
    exit 1
} else {
    Write-Host "  Read-only health check finished. Review any [WARN] reminders above before rebooting." -ForegroundColor Green
    exit 0
}
