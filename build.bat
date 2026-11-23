@echo off
rem Builds the mod (build\guard\bink2w64.dll), a negative-control build with the save protection compiled out
rem (build\negctl\bink2w64.dll) and the offline test harness (build\tests\somguard_tests.exe).
rem Needs Visual Studio 2022 or newer with the "Desktop development with C++" workload.
setlocal
where cl >nul 2>nul && goto :have_cl
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (echo vswhere.exe not found: install Visual Studio with the C++ workload & exit /b 1)
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (echo Visual Studio C++ tools not found & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
:have_cl
cd /d "%~dp0"
if not exist build\guard mkdir build\guard
if not exist build\negctl mkdir build\negctl
if not exist build\tests mkdir build\tests

rem The mod (named bink2w64.dll so its forwarders target the game's original, renamed bink2w64_.dll)
cl /nologo /std:c++20 /W4 /WX /O2 /MT /EHsc /LD src\somguard.cpp /Fobuild\guard\ /Fe:build\guard\bink2w64.dll /link /NOLOGO || exit /b 1
rem Negative control: protection compiled out; the protection tests must fail against it
cl /nologo /std:c++20 /W4 /WX /O2 /MT /EHsc /LD /DSOMGUARD_NO_PROTECT src\somguard.cpp /Fobuild\negctl\ /Fe:build\negctl\bink2w64.dll /link /NOLOGO || exit /b 1
rem Test harness
cl /nologo /std:c++20 /W4 /WX /O2 /MT /EHsc tests\somguard_tests.cpp /Fobuild\tests\ /Fe:build\tests\somguard_tests.exe /link /NOLOGO ws2_32.lib shell32.lib || exit /b 1
echo BUILD OK
