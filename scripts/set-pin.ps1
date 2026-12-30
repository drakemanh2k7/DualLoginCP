param(
    [string]$Domain1,
    [string]$User1,
    [string]$RealPassword1,
    [string]$Pin1,
    [string]$Domain2,
    [string]$User2,
    [string]$RealPassword2,
    [string]$Pin2,
    [ValidateSet("", "Hybrid", "SilentFallback", "ContextualRecovery")]
    [string]$RecoveryMode = "",
    [ValidateSet("en", "vi")]
    [string]$Lang = "en",
    [int]$Iterations = 150000,
    [string]$ToolPath
)

$ErrorActionPreference = "Stop"

$msg = if ($Lang -eq "vi") {
    @{
        NeedAdmin       = "Vui long chay script nay bang quyen Administrator (Run as Administrator)."
        ToolNotFound    = "Khong tim thay DualLoginPinTool.exe. Hay build project (Release|x64) truoc."
        BannerTitle     = "  DualLoginCP - Cau hinh ban dau cho 2 tai khoan & Quick PIN"
        BannerSub       = "  (Ho tro PIN dang 4 so + 1 ky tu dac biet, vd: 1234@)"
        SetModeFail     = "Khong the luu RecoveryMode '{0}'."
        PromptDomain1   = "Tai khoan 1 - Domain ('.' cho Local hoac 'MicrosoftAccount')"
        PromptUser1     = "Tai khoan 1 - Username"
        PromptPass1     = "Tai khoan 1 - Mat khau day du (Real Password)"
        PromptPin1      = "Tai khoan 1 - Quick PIN (vd: 1234@)"
        PromptDomain2   = "Tai khoan 2 - Domain ('.' cho Local hoac 'MicrosoftAccount')"
        PromptUser2     = "Tai khoan 2 - Username"
        PromptPass2     = "Tai khoan 2 - Mat khau day du (Real Password)"
        PromptPin2      = "Tai khoan 2 - Quick PIN (vd: 1234#)"
        ErrSamePin      = "LOI: PIN 1 va PIN 2 BAT BUOC phai khac nhau!"
        ErrSamePass     = "LOI: Mat khau day du cua 2 tai khoan phai khac nhau!"
        ErrCrossMatch   = "LOI: Ma PIN cua tai khoan nay khong duoc trung mat khau cua tai khoan kia!"
        ErrIterRange    = "LOI: Iterations phai nam trong khoang 100000..300000."
        ErrToolFailed   = "DualLoginPinTool.exe that bai voi ma thoat {0}."
    }
} else {
    @{
        NeedAdmin       = "Please run this script as Administrator."
        ToolNotFound    = "DualLoginPinTool.exe not found. Please build the project (Release|x64) first."
        BannerTitle     = "  DualLoginCP - Initial 2-Account & Quick PIN Setup"
        BannerSub       = "  (Supports Quick PINs such as 4 digits + 1 symbol, e.g. 1234@)"
        SetModeFail     = "Failed to save RecoveryMode '{0}'."
        PromptDomain1   = "Account 1 - Domain ('.' for Local or 'MicrosoftAccount')"
        PromptUser1     = "Account 1 - Username"
        PromptPass1     = "Account 1 - Full Windows Password"
        PromptPin1      = "Account 1 - Quick PIN (e.g. 1234@)"
        PromptDomain2   = "Account 2 - Domain ('.' for Local or 'MicrosoftAccount')"
        PromptUser2     = "Account 2 - Username"
        PromptPass2     = "Account 2 - Full Windows Password"
        PromptPin2      = "Account 2 - Quick PIN (e.g. 5678#)"
        ErrSamePin      = "ERROR: Quick PIN 1 and Quick PIN 2 MUST be different!"
        ErrSamePass     = "ERROR: Full passwords for Account 1 and Account 2 must be different!"
        ErrCrossMatch   = "ERROR: One account's Quick PIN must not match the other account's full password!"
        ErrIterRange    = "ERROR: Iterations must be within 100000..300000."
        ErrToolFailed   = "DualLoginPinTool.exe failed with exit code {0}."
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

Write-Host "=================================================================="
Write-Host $msg.BannerTitle
Write-Host $msg.BannerSub
Write-Host "=================================================================="

if ($RecoveryMode) {
    & $ToolPath --set-recovery-mode $RecoveryMode
    if ($LASTEXITCODE -ne 0) {
        throw ($msg.SetModeFail -f $RecoveryMode)
    }
}

if (-not $Domain1)       { $Domain1       = Read-Host $msg.PromptDomain1 }
if (-not $User1)         { $User1         = Read-Host $msg.PromptUser1 }
if (-not $RealPassword1) { $RealPassword1 = Read-PlainSecret $msg.PromptPass1 }
if (-not $Pin1)          { $Pin1          = Read-PlainSecret $msg.PromptPin1 }

if (-not $Domain2)       { $Domain2       = Read-Host $msg.PromptDomain2 }
if (-not $User2)         { $User2         = Read-Host $msg.PromptUser2 }
if (-not $RealPassword2) { $RealPassword2 = Read-PlainSecret $msg.PromptPass2 }
if (-not $Pin2)          { $Pin2          = Read-PlainSecret $msg.PromptPin2 }

if ($Pin1 -ceq $Pin2) {
    throw $msg.ErrSamePin
}
if ($RealPassword1 -ceq $RealPassword2) {
    throw $msg.ErrSamePass
}
if ($Pin1 -ceq $RealPassword2 -or $Pin2 -ceq $RealPassword1) {
    throw $msg.ErrCrossMatch
}
if ($Iterations -lt 100000 -or $Iterations -gt 300000) {
    throw $msg.ErrIterRange
}

# Pipe all values over UTF-8 stdin (never command-line arguments)
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $ToolPath
$psi.Arguments = "--configure-stdin"
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
$psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

$proc = New-Object System.Diagnostics.Process
$proc.StartInfo = $psi
[void]$proc.Start()

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$writer = New-Object System.IO.StreamWriter($proc.StandardInput.BaseStream, $utf8NoBom)
$writer.WriteLine($Domain1)
$writer.WriteLine($User1)
$writer.WriteLine($RealPassword1)
$writer.WriteLine($Pin1)
$writer.WriteLine($Domain2)
$writer.WriteLine($User2)
$writer.WriteLine($RealPassword2)
$writer.WriteLine($Pin2)
$writer.WriteLine($Iterations.ToString())
$writer.Flush()
$writer.Close()

$stdout = $proc.StandardOutput.ReadToEnd()
$stderr = $proc.StandardError.ReadToEnd()
$proc.WaitForExit()

if ($stdout) { Write-Host $stdout.TrimEnd() }
if ($stderr) { Write-Warning $stderr.TrimEnd() }

if ($proc.ExitCode -ne 0) {
    throw ($msg.ErrToolFailed -f $proc.ExitCode)
}
