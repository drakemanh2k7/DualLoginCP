@echo off
setlocal EnableExtensions EnableDelayedExpansion

echo ================================================================
echo  DualLoginCP - Cong cu cuu ho WinPE / WinRE (Offline Removal)
echo ================================================================
echo.

echo [1/4] Dang quet cac o dia chua he dieu hanh Windows...
set "DETECTED_DRIVE="
set "FOUND_COUNT=0"
for %%D in (C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
    if exist "%%D:\Windows\System32\config\SOFTWARE" (
        set /a FOUND_COUNT+=1
        set "DETECTED_DRIVE=%%D"
        if exist "%%D:\Windows\System32\DualLoginCP.dll" (
            echo   - Tim thay Windows tai %%D:\  [CO DualLoginCP.dll]
        ) else (
            echo   - Tim thay Windows tai %%D:\
        )
    )
)

if "%FOUND_COUNT%"=="0" (
    echo [CANH BAO] Khong tu dong tim thay phan vung Windows nao.
    echo            Neu o dia dang bat BitLocker, hay mo khoa truoc bang lenh:
    echo              manage-bde -unlock C: -RecoveryPassword ^<48-so-recovery-key^>
    echo            ^(thay C: bang ky tu o dia that trong WinPE/WinRE^).
    echo.
)

set "WIN_DRIVE=%DETECTED_DRIVE%"
if defined DETECTED_DRIVE (
    set /p "USER_INPUT=Nhap ky tu o dia Windows (Enter de dung mac dinh %DETECTED_DRIVE%): "
) else (
    set /p "USER_INPUT=Nhap ky tu o dia Windows (vi du C hoac D): "
)

if not "%USER_INPUT%"=="" set "WIN_DRIVE=%USER_INPUT%"
set "WIN_DRIVE=%WIN_DRIVE:~0,1%"

if "%WIN_DRIVE%"=="" (
    echo [LOI] Chua nhap ky tu o dia hop le.
    pause
    exit /b 1
)

set "HIVE_PATH=%WIN_DRIVE%:\Windows\System32\config\SOFTWARE"
set "DLL_PATH=%WIN_DRIVE%:\Windows\System32\DualLoginCP.dll"

if not exist "%HIVE_PATH%" (
    echo [LOI] Khong tim thay "%HIVE_PATH%".
    echo       Kiem tra lai ky tu o dia hoac mo khoa BitLocker truoc:
    echo         manage-bde -unlock %WIN_DRIVE%: -RecoveryPassword ^<48-so-recovery-key^>
    pause
    exit /b 1
)

echo.
echo [2/4] Xoa DLL tai "%DLL_PATH%"...
if exist "%DLL_PATH%" (
    del /f /q "%DLL_PATH%"
    if exist "%DLL_PATH%" (
        echo [CANH BAO] Khong the xoa "%DLL_PATH%", van tiep tuc go Registry.
    ) else (
        echo       Da xoa DualLoginCP.dll thanh cong.
    )
) else (
    echo       Khong thay DualLoginCP.dll (co the da duoc xoa truoc do).
)

echo.
echo [3/4] Nap offline Registry hive "%HIVE_PATH%" vao HKLM\OFFLINE...
reg.exe load HKLM\OFFLINE "%HIVE_PATH%"
if errorlevel 1 (
    echo [LOI] Khong the nap hive SOFTWARE. Kiem tra quyen hoac trang thai BitLocker.
    pause
    exit /b 1
)

echo       Xoa cac khoa Credential Provider, Filter, CLSID va cau hinh DualLoginCP...
reg.exe delete "HKLM\OFFLINE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{a227867c-51f9-4087-9068-5777ba4c8371}" /f >nul 2>&1
reg.exe delete "HKLM\OFFLINE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{58fac9da-31e0-41c1-8b78-67f939c0b22b}" /f >nul 2>&1
reg.exe delete "HKLM\OFFLINE\Classes\CLSID\{a227867c-51f9-4087-9068-5777ba4c8371}" /f >nul 2>&1
reg.exe delete "HKLM\OFFLINE\Classes\CLSID\{58fac9da-31e0-41c1-8b78-67f939c0b22b}" /f >nul 2>&1
reg.exe delete "HKLM\OFFLINE\DualLoginCP" /f >nul 2>&1

echo.
echo [4/4] Go nap offline Registry hive HKLM\OFFLINE...
reg.exe unload HKLM\OFFLINE
if errorlevel 1 (
    echo [CANH BAO] reg unload bao loi - hay dong tat ca cua so Regedit neu dang mo roi chay:
    echo            reg unload HKLM\OFFLINE
    pause
    exit /b 1
)

echo.
echo [THANH CONG] Da go bo hoan toan DualLoginCP khoi o %WIN_DRIVE%:\.
echo              Hay khoi dong lai may de tro ve man hinh dang nhap goc cua Windows.
pause
exit /b 0
