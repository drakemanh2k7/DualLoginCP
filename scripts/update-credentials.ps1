<#
.SYNOPSIS
    DualLoginCP - Unified "Update Password / PIN" utility.
.DESCRIPTION
    Allows updating Quick PIN only (when Windows password has not changed) or
    updating Windows Password + Quick PIN (when Windows password changed or
    PinNeedsResync == 1) for Slot 1, Slot 2, or both.
#>
param(
    [ValidateSet("en", "vi")]
    [string]$Lang = "en",
    [int]$Iterations = 150000,
    [string]$ToolPath
)

$ErrorActionPreference = "Stop"

$msg = if ($Lang -eq "vi") {
    @{
        NeedAdmin        = "Vui long chay cong cu nay bang quyen Administrator (Run as Administrator)."
        ToolNotFound     = "Khong tim thay DualLoginPinTool.exe."
        StatusFail       = "Khong the doc trang thai DualLoginCP: {0}"
        RecoveryLabel    = "  RecoveryMode hien tai : {0}"
        NotConfigured    = "Slot {0} : [Chua cau hinh]"
        ResyncFlag       = "  [CAN DONG BO LAI PIN - PinNeedsResync=1]"
        Menu1            = "  [1] Cap nhat Slot 1"
        Menu2            = "  [2] Cap nhat Slot 2"
        Menu3            = "  [3] Cap nhat ca 2 tai khoan (Slot 1 & Slot 2)"
        MenuQ            = "  [Q] Thoat"
        PromptChoice     = "Chon muc [1 / 2 / 3 / Q]"
        InvalidChoice    = "Lua chon khong hop le: {0}"
        WarnNotConf      = "Slot {0} chua duoc cau hinh ban dau. Hay chay set-pin.ps1 truoc."
        UpdatingSlot     = "--- Dang cap nhat Slot {0}: {1}\{2} ---"
        ResyncNotice1    = "[THONG BAO] Phat hien PinNeedsResync = 1 (mat khau Windows da thay doi)."
        ResyncNotice2    = "            Tu dong mo nhanh cap nhat Mat khau Windows moi + dong bo PIN."
        PromptPwdChanged = "Mat khau Windows cua tai khoan nay da thay doi chua? (Y/N)"
        InvalidYN        = "Vui long nhap Y hoac N."
        ModePinOnly      = "[Che do doi Quick PIN - Bo qua truong mat khau Windows]"
        PromptCurPin     = "Nhap PIN hien tai"
        PromptNewPin     = "Nhap PIN moi"
        PromptConfPin    = "Xac nhan lai PIN moi"
        ErrPinEmpty      = "PIN hien tai va PIN moi khong duoc de trong."
        ErrPinMismatch   = "PIN moi va xac nhan PIN moi khong khop!"
        ErrPinFail       = "Cap nhat PIN cho Slot {0} that bai (ExitCode={1})."
        ModePwdAndPin    = "[Che do dong bo Mat khau Windows moi & Quick PIN]"
        PromptNewWinPwd  = "Nhap Mat khau Windows moi"
        ErrWinPwdEmpty   = "Mat khau Windows moi khong duoc de trong."
        PromptNewOrKeep  = "Nhap PIN moi, hoac nhan Enter de giu lai PIN cu"
        KeepPinNotice    = "He thong khong luu PIN tho. Vui long go xac nhan lai PIN cu 1 lan."
        PromptConfOldPin = "Xac nhan lai PIN cu"
        ErrSinglePinEmp  = "PIN khong duoc de trong."
        ErrSlotFail      = "Cap nhat Mat khau & PIN cho Slot {0} that bai (ExitCode={1})."
        Done             = "[HOAN TAT] Cap nhat thong tin dang nhap thanh cong."
    }
} else {
    @{
        NeedAdmin        = "Please run this tool as Administrator."
        ToolNotFound     = "DualLoginPinTool.exe not found."
        StatusFail       = "Failed to read DualLoginCP status: {0}"
        RecoveryLabel    = "  Current RecoveryMode  : {0}"
        NotConfigured    = "Slot {0} : [Not configured]"
        ResyncFlag       = "  [PIN RESYNC REQUIRED - PinNeedsResync=1]"
        Menu1            = "  [1] Update Slot 1"
        Menu2            = "  [2] Update Slot 2"
        Menu3            = "  [3] Update both accounts (Slot 1 & Slot 2)"
        MenuQ            = "  [Q] Quit"
        PromptChoice     = "Select an option [1 / 2 / 3 / Q]"
        InvalidChoice    = "Invalid selection: {0}"
        WarnNotConf      = "Slot {0} is not configured yet. Please run set-pin.ps1 first."
        UpdatingSlot     = "--- Updating Slot {0}: {1}\{2} ---"
        ResyncNotice1    = "[NOTICE] PinNeedsResync = 1 detected (Windows password was changed)."
        ResyncNotice2    = "         Automatically entering Windows Password + Quick PIN resync flow."
        PromptPwdChanged = "Has this account's Windows password changed? (Y/N)"
        InvalidYN        = "Please enter Y or N."
        ModePinOnly      = "[Quick PIN rotation mode - Windows password unchanged]"
        PromptCurPin     = "Enter current Quick PIN"
        PromptNewPin     = "Enter new Quick PIN"
        PromptConfPin    = "Confirm new Quick PIN"
        ErrPinEmpty      = "Current PIN and new PIN must not be empty."
        ErrPinMismatch   = "New PIN and confirmation PIN do not match!"
        ErrPinFail       = "Failed to update Quick PIN for Slot {0} (ExitCode={1})."
        ModePwdAndPin    = "[Windows Password & Quick PIN resync mode]"
        PromptNewWinPwd  = "Enter new Windows Password"
        ErrWinPwdEmpty   = "New Windows password must not be empty."
        PromptNewOrKeep  = "Enter new Quick PIN, or press Enter to keep current PIN"
        KeepPinNotice    = "Plaintext PINs are never stored. Please re-enter your current PIN once."
        PromptConfOldPin = "Confirm current Quick PIN"
        ErrSinglePinEmp  = "PIN must not be empty."
        ErrSlotFail      = "Failed to update Password & PIN for Slot {0} (ExitCode={1})."
        Done             = "[DONE] Credentials updated successfully."
    }
}

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw $msg.NeedAdmin
}

function Read-PlainSecret([string]$PromptText) {
    $sec = Read-Host -Prompt $PromptText -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Invoke-PinTool([string]$ExePath, [string]$Arguments, [string[]]$StdinLines) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = ($null -ne $StdinLines)
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    if ($null -ne $StdinLines) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($proc.StandardInput.BaseStream, $utf8NoBom)
        foreach ($line in $StdinLines) {
            $writer.WriteLine($line)
        }
        $writer.Flush()
        $writer.Close()
    }

    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()

    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdout.Trim()
        StdErr   = $stderr.Trim()
    }
}

# Locate DualLoginPinTool.exe
if (-not $ToolPath) {
    $candidates = @(
        (Join-Path $PSScriptRoot "DualLoginPinTool.exe"),
        (Join-Path $PSScriptRoot "..\src\x64\Release\DualLoginPinTool.exe"),
        (Join-Path $env:ProgramFiles "DualLoginCP\DualLoginPinTool.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            $ToolPath = (Resolve-Path $c).Path
            break
        }
    }
}
if (-not $ToolPath -or -not (Test-Path $ToolPath)) {
    throw $msg.ToolNotFound
}

$statusRes = Invoke-PinTool -ExePath $ToolPath -Arguments "--status-json" -StdinLines $null
if ($statusRes.ExitCode -ne 0 -or -not $statusRes.StdOut) {
    throw ($msg.StatusFail -f $statusRes.StdErr)
}
$status = $statusRes.StdOut | ConvertFrom-Json

Write-Host "=================================================================="
Write-Host "  DualLoginCP - Update Password & PIN"
Write-Host "=================================================================="
Write-Host ($msg.RecoveryLabel -f $status.recoveryMode)

function Format-SlotSummary($slotObj, [int]$idx) {
    if (-not $slotObj.configured) {
        return ($msg.NotConfigured -f $idx)
    }
    $flag = if ($slotObj.pinNeedsResync) { $msg.ResyncFlag } else { "" }
    return ("Slot {0} : {1}\{2} (PinLen={3}){4}" -f $idx, $slotObj.domain, $slotObj.username, $slotObj.pinLength, $flag)
}

Write-Host ("  " + (Format-SlotSummary $status.slot1 1))
Write-Host ("  " + (Format-SlotSummary $status.slot2 2))
Write-Host "------------------------------------------------------------------"
Write-Host $msg.Menu1
Write-Host $msg.Menu2
Write-Host $msg.Menu3
Write-Host $msg.MenuQ
Write-Host ""

$choice = (Read-Host $msg.PromptChoice).Trim().ToUpperInvariant()
$targetSlots = @()
switch ($choice) {
    "1" { $targetSlots = @(1) }
    "2" { $targetSlots = @(2) }
    "3" { $targetSlots = @(1, 2) }
    "Q" { return }
    default { throw ($msg.InvalidChoice -f $choice) }
}

foreach ($slotIdx in $targetSlots) {
    $slotObj = if ($slotIdx -eq 1) { $status.slot1 } else { $status.slot2 }
    if (-not $slotObj.configured) {
        Write-Warning ($msg.WarnNotConf -f $slotIdx)
        continue
    }

    Write-Host ""
    Write-Host ($msg.UpdatingSlot -f $slotIdx, $slotObj.domain, $slotObj.username)

    $passwordChanged = $false
    if ($slotObj.pinNeedsResync) {
        Write-Host $msg.ResyncNotice1
        Write-Host $msg.ResyncNotice2
        $passwordChanged = $true
    } else {
        $ans = (Read-Host $msg.PromptPwdChanged).Trim().ToUpperInvariant()
        if ($ans -eq "Y" -or $ans -eq "YES") {
            $passwordChanged = $true
        } elseif ($ans -eq "N" -or $ans -eq "NO") {
            $passwordChanged = $false
        } else {
            throw $msg.InvalidYN
        }
    }

    if (-not $passwordChanged) {
        # Branch N: Windows password unchanged -> only re-wrap PIN in RAM
        Write-Host $msg.ModePinOnly
        $currentPin = Read-PlainSecret $msg.PromptCurPin
        $newPin     = Read-PlainSecret $msg.PromptNewPin
        $confirmPin = Read-PlainSecret $msg.PromptConfPin

        if (-not $currentPin -or -not $newPin) {
            throw $msg.ErrPinEmpty
        }
        if ($newPin -cne $confirmPin) {
            throw $msg.ErrPinMismatch
        }

        $res = Invoke-PinTool -ExePath $ToolPath -Arguments "--change-pin-stdin" -StdinLines @(
            $slotIdx.ToString(),
            $currentPin,
            $newPin,
            $Iterations.ToString()
        )
        $currentPin = $null; $newPin = $null; $confirmPin = $null

        if ($res.StdOut) { Write-Host $res.StdOut }
        if ($res.StdErr) { Write-Warning $res.StdErr }
        if ($res.ExitCode -ne 0) {
            throw ($msg.ErrPinFail -f $slotIdx, $res.ExitCode)
        }
    } else {
        # Branch Y (or PinNeedsResync == 1): Update Windows password + new or kept PIN
        Write-Host $msg.ModePwdAndPin
        $newWinPwd = Read-PlainSecret $msg.PromptNewWinPwd
        if (-not $newWinPwd) {
            throw $msg.ErrWinPwdEmpty
        }

        $newPin = Read-PlainSecret $msg.PromptNewOrKeep
        if (-not $newPin) {
            Write-Host $msg.KeepPinNotice
            $newPin = Read-PlainSecret $msg.PromptConfOldPin
            if (-not $newPin) {
                throw $msg.ErrSinglePinEmp
            }
        } else {
            $confirmPin = Read-PlainSecret $msg.PromptConfPin
            if ($newPin -cne $confirmPin) {
                throw $msg.ErrPinMismatch
            }
            $confirmPin = $null
        }

        $res = Invoke-PinTool -ExePath $ToolPath -Arguments "--update-slot-stdin" -StdinLines @(
            $slotIdx.ToString(),
            $newWinPwd,
            $newPin,
            $Iterations.ToString()
        )
        $newWinPwd = $null; $newPin = $null

        if ($res.StdOut) { Write-Host $res.StdOut }
        if ($res.StdErr) { Write-Warning $res.StdErr }
        if ($res.ExitCode -ne 0) {
            throw ($msg.ErrSlotFail -f $slotIdx, $res.ExitCode)
        }
    }
}

Write-Host ""
Write-Host $msg.Done
