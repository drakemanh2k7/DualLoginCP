<#
.SYNOPSIS
    Interactive / CI build script for DualLoginCP (Release|x64).
.DESCRIPTION
    Requires selecting one of the 3 Password Recovery Modes (Hybrid, SilentFallback,
    or ContextualRecovery) as the compiled-in default before invoking MSBuild.
#>
param(
    [ValidateSet("", "Hybrid", "SilentFallback", "ContextualRecovery")]
    [string]$RecoveryMode = "",
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [switch]$UseStaticFallback
)

$ErrorActionPreference = "Stop"

if (-not $RecoveryMode) {
    Write-Host "=================================================================="
    Write-Host "  DualLoginCP - Chon che do dong bo mat khau mac dinh khi build"
    Write-Host "=================================================================="
    Write-Host "  [1] Hybrid (Khuyen nghi)     : Ho tro ca Cach 1 (go pass moi) + Cach 2 (go pass cu)"
    Write-Host "  [2] SilentFallback (Cach 1)  : Tu do ngam toi da 2 tai khoan khi go pass moi"
    Write-Host "  [3] ContextualRecovery (C2)  : Go pass cu -> khoa dung tai khoan & nhac nhap pass moi"
    Write-Host ""
    $pick = (Read-Host "Chon che do [1 / 2 / 3]").Trim()
    switch ($pick) {
        "1" { $RecoveryMode = "Hybrid" }
        "2" { $RecoveryMode = "SilentFallback" }
        "3" { $RecoveryMode = "ContextualRecovery" }
        default { throw "Lua chon khong hop le. Hay chon 1, 2 hoac 3." }
    }
}

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$msbuild = $null
if (Test-Path $vswhere) {
    $msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe | Select-Object -First 1
}
if (-not $msbuild) {
    $cmd = Get-Command msbuild.exe -ErrorAction SilentlyContinue
    if ($cmd) { $msbuild = $cmd.Source }
}
if (-not $msbuild -or -not (Test-Path $msbuild)) {
    throw "Khong tim thay MSBuild.exe. Hay cai Visual Studio Build Tools voi workload C++."
}

$slnPath = Join-Path $PSScriptRoot "..\src\DualLoginCP.sln"
$staticProp = if ($UseStaticFallback) { "true" } else { "false" }

Write-Host "Building DualLoginCP ($Configuration|x64) | Default RecoveryMode=$RecoveryMode | StaticFallback=$staticProp"
& $msbuild $slnPath `
    /t:Rebuild `
    /p:Configuration=$Configuration `
    /p:Platform=x64 `
    /p:RecoveryMode=$RecoveryMode `
    /p:UseStaticFallback=$staticProp `
    /m /nologo

if ($LASTEXITCODE -ne 0) {
    throw "MSBuild failed with exit code $LASTEXITCODE."
}

Write-Host "[OK] Build succeeded: src\x64\$Configuration\DualLoginCP.dll & DualLoginPinTool.exe"
