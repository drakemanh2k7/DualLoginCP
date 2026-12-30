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
    [int]$Iterations = 150000,
    [string]$ToolPath
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Vui long chay script nay bang quyen Administrator (Run as Administrator)."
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
    throw "Khong tim thay DualLoginPinTool.exe. Hay build project (Release|x64) truoc."
}

Write-Host "=================================================================="
Write-Host "  DualLoginCP - Cau hinh ban dau cho 2 tai khoan & Quick PIN"
Write-Host "  (Ho tro PIN dang 4 so + 1 ky tu dac biet, vd: 1234@)"
Write-Host "=================================================================="

if ($RecoveryMode) {
    & $ToolPath --set-recovery-mode $RecoveryMode
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the luu RecoveryMode '$RecoveryMode'."
    }
}

if (-not $Domain1)       { $Domain1       = Read-Host "Tai khoan 1 - Domain ('.' cho Local hoac 'MicrosoftAccount')" }
if (-not $User1)         { $User1         = Read-Host "Tai khoan 1 - Username" }
if (-not $RealPassword1) { $RealPassword1 = Read-PlainSecret "Tai khoan 1 - Mat khau day du (Real Password)" }
if (-not $Pin1)          { $Pin1          = Read-PlainSecret "Tai khoan 1 - Quick PIN (vd: 1234@)" }

if (-not $Domain2)       { $Domain2       = Read-Host "Tai khoan 2 - Domain ('.' cho Local hoac 'MicrosoftAccount')" }
if (-not $User2)         { $User2         = Read-Host "Tai khoan 2 - Username" }
if (-not $RealPassword2) { $RealPassword2 = Read-PlainSecret "Tai khoan 2 - Mat khau day du (Real Password)" }
if (-not $Pin2)          { $Pin2          = Read-PlainSecret "Tai khoan 2 - Quick PIN (vd: 1234#)" }

if ($Pin1 -ceq $Pin2) {
    throw "LOI: PIN 1 va PIN 2 BAT BUOC phai khac nhau!"
}
if ($RealPassword1 -ceq $RealPassword2) {
    throw "LOI: Mat khau day du cua 2 tai khoan phai khac nhau!"
}
if ($Pin1 -ceq $RealPassword2 -or $Pin2 -ceq $RealPassword1) {
    throw "LOI: Ma PIN cua tai khoan nay khong duoc trung mat khau cua tai khoan kia!"
}
if ($Iterations -lt 100000 -or $Iterations -gt 300000) {
    throw "LOI: Iterations phai nam trong khoang 100000..300000."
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
    throw "DualLoginPinTool.exe that bai voi ma thoat $($proc.ExitCode)."
}
