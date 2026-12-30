<#
.SYNOPSIS
    DualLoginCP - Unified "Update Password / PIN" utility.
.DESCRIPTION
    Allows updating Quick PIN only (when Windows password has not changed) or
    updating Windows Password + Quick PIN (when Windows password changed or
    PinNeedsResync == 1) for Slot 1, Slot 2, or both.
#>
param(
    [int]$Iterations = 150000,
    [string]$ToolPath
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Vui long chay cong cu nay bang quyen Administrator (Run as Administrator)."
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
    throw "Khong tim thay DualLoginPinTool.exe."
}

$statusRes = Invoke-PinTool -ExePath $ToolPath -Arguments "--status-json" -StdinLines $null
if ($statusRes.ExitCode -ne 0 -or -not $statusRes.StdOut) {
    throw "Khong the doc trang thai DualLoginCP: $($statusRes.StdErr)"
}
$status = $statusRes.StdOut | ConvertFrom-Json

Write-Host "=================================================================="
Write-Host "  DualLoginCP - Update Password & PIN"
Write-Host "=================================================================="
Write-Host ("  RecoveryMode hien tai : {0}" -f $status.recoveryMode)

function Format-SlotSummary($slotObj, [int]$idx) {
    if (-not $slotObj.configured) {
        return "Slot $idx : [Chua cau hinh]"
    }
    $flag = if ($slotObj.pinNeedsResync) { "  [CAN DONG BO LAI PIN - PinNeedsResync=1]" } else { "" }
    return ("Slot {0} : {1}\{2} (PinLen={3}){4}" -f $idx, $slotObj.domain, $slotObj.username, $slotObj.pinLength, $flag)
}

Write-Host ("  " + (Format-SlotSummary $status.slot1 1))
Write-Host ("  " + (Format-SlotSummary $status.slot2 2))
Write-Host "------------------------------------------------------------------"
Write-Host "  [1] Cap nhat Slot 1"
Write-Host "  [2] Cap nhat Slot 2"
Write-Host "  [3] Cap nhat ca 2 tai khoan (Slot 1 & Slot 2)"
Write-Host "  [Q] Thoat"
Write-Host ""

$choice = (Read-Host "Chon muc [1 / 2 / 3 / Q]").Trim().ToUpperInvariant()
$targetSlots = @()
switch ($choice) {
    "1" { $targetSlots = @(1) }
    "2" { $targetSlots = @(2) }
    "3" { $targetSlots = @(1, 2) }
    "Q" { return }
    default { throw "Lua chon khong hop le: $choice" }
}

foreach ($slotIdx in $targetSlots) {
    $slotObj = if ($slotIdx -eq 1) { $status.slot1 } else { $status.slot2 }
    if (-not $slotObj.configured) {
        Write-Warning "Slot $slotIdx chua duoc cau hinh ban dau. Hay chay set-pin.ps1 truoc."
        continue
    }

    Write-Host ""
    Write-Host ("--- Dang cap nhat Slot {0}: {1}\{2} ---" -f $slotIdx, $slotObj.domain, $slotObj.username)

    $passwordChanged = $false
    if ($slotObj.pinNeedsResync) {
        Write-Host "[THONG BAO] Phat hien PinNeedsResync = 1 (mat khau Windows da thay doi)."
        Write-Host "            Tu dong mo nhanh cap nhat Mat khau Windows moi + dong bo PIN."
        $passwordChanged = $true
    } else {
        $ans = (Read-Host "Mat khau Windows cua tai khoan nay da thay doi chua? (Y/N)").Trim().ToUpperInvariant()
        if ($ans -eq "Y" -or $ans -eq "YES") {
            $passwordChanged = $true
        } elseif ($ans -eq "N" -or $ans -eq "NO") {
            $passwordChanged = $false
        } else {
            throw "Vui long nhap Y hoac N."
        }
    }

    if (-not $passwordChanged) {
        # Branch N: Windows password unchanged -> only re-wrap PIN in RAM
        Write-Host "[Che do doi Quick PIN - Bo qua truong mat khau Windows]"
        $currentPin = Read-PlainSecret "Nhap PIN hien tai"
        $newPin     = Read-PlainSecret "Nhap PIN moi"
        $confirmPin = Read-PlainSecret "Xac nhan lai PIN moi"

        if (-not $currentPin -or -not $newPin) {
            throw "PIN hien tai va PIN moi khong duoc de trong."
        }
        if ($newPin -cne $confirmPin) {
            throw "PIN moi va xac nhan PIN moi khong khop!"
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
            throw "Cap nhat PIN cho Slot $slotIdx that bai (ExitCode=$($res.ExitCode))."
        }
    } else {
        # Branch Y (or PinNeedsResync == 1): Update Windows password + new or kept PIN
        Write-Host "[Che do dong bo Mat khau Windows moi & Quick PIN]"
        $newWinPwd = Read-PlainSecret "Nhap Mat khau Windows moi"
        if (-not $newWinPwd) {
            throw "Mat khau Windows moi khong duoc de trong."
        }

        $newPin = Read-PlainSecret "Nhap PIN moi, hoac nhan Enter de giu lai PIN cu"
        if (-not $newPin) {
            Write-Host "He thong khong luu PIN tho. Vui long go xac nhan lai PIN cu 1 lan."
            $newPin = Read-PlainSecret "Xac nhan lai PIN cu"
            if (-not $newPin) {
                throw "PIN khong duoc de trong."
            }
        } else {
            $confirmPin = Read-PlainSecret "Xac nhan lai PIN moi"
            if ($newPin -cne $confirmPin) {
                throw "PIN moi va xac nhan PIN moi khong khop!"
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
            throw "Cap nhat Mat khau & PIN cho Slot $slotIdx that bai (ExitCode=$($res.ExitCode))."
        }
    }
}

Write-Host ""
Write-Host "[HOAN TAT] Cap nhat thong tin dang nhap thanh cong."
