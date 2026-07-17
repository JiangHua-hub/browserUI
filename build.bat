@echo off
setlocal

set "ROOT=%~dp0"
set "ROOT=%ROOT:~0,-1%"
set "VS_VCVARS=D:\Visual Studio\VC\Auxiliary\Build\vcvars64.bat"
set "QT_ROOT=C:\Qt\6.10.1\msvc2022_64"
set "NINJA_EXE=C:\Qt\Tools\Ninja\ninja.exe"
set "BUILD_DIR=%ROOT%\build\msvc-release"
set "CHROME_SOURCE_DIR=%ROOT%\chrome"

if not exist "%CHROME_SOURCE_DIR%\Chrome-bin\chrome.exe" (
    if exist "D:\QT_programe\RuyiBroswerUI\RuyiBrowserUI-Installer\chrome\Chrome-bin\chrome.exe" (
        set "CHROME_SOURCE_DIR=D:\QT_programe\RuyiBroswerUI\RuyiBrowserUI-Installer\chrome"
    )
)

if not exist "%VS_VCVARS%" (
    echo [ERROR] Visual Studio vcvars64.bat not found:
    echo         %VS_VCVARS%
    exit /b 1
)

if not exist "%QT_ROOT%\lib\cmake\Qt6\Qt6Config.cmake" (
    echo [ERROR] Qt 6 not found:
    echo         %QT_ROOT%
    exit /b 1
)

if not exist "%NINJA_EXE%" (
    echo [ERROR] Ninja not found:
    echo         %NINJA_EXE%
    exit /b 1
)

where go >nul 2>nul
if errorlevel 1 (
    echo [ERROR] go executable not found in PATH
    exit /b 1
)

call "%VS_VCVARS%" >nul
if errorlevel 1 exit /b %errorlevel%

set "QTFRAMEWORK_BYPASS_LICENSE_CHECK=1"
cd /d "%ROOT%"

cmake -S "%ROOT%" -B "%BUILD_DIR%" -G Ninja ^
  -DCMAKE_BUILD_TYPE=Release ^
  -DCMAKE_PREFIX_PATH="%QT_ROOT%" ^
  -DCMAKE_MAKE_PROGRAM="%NINJA_EXE%" ^
  -DCMAKE_C_COMPILER=cl.exe ^
  -DCMAKE_CXX_COMPILER=cl.exe ^
  "-DRUYI_CHROME_SOURCE_DIR=%CHROME_SOURCE_DIR%"
if errorlevel 1 exit /b %errorlevel%

cmake --build "%BUILD_DIR%"
if errorlevel 1 exit /b %errorlevel%

echo.
echo BUILD SUCCESS
echo Output: %BUILD_DIR%\bin\RuyiUnifiedBrowser.exe
echo Proxy : %BUILD_DIR%\bin\proxy.exe
echo Chrome: %BUILD_DIR%\bin\chrome\Chrome-bin\chrome.exe
endlocal
