@echo off
rem Builds a rules pack (src\rulespack.rc): the rules file inside a DLL without code, so
rem that it can be signed like the exes.
rem   build-rules-pack.bat <rules file> <out.dll> <a> <b> <c> <d>     (a.b.c.d = its version)
rem Called by scripts\make-rules-pack.ps1 and by tests\run-agent-tests.bat.
setlocal
if "%~6"=="" (echo usage: build-rules-pack.bat ^<rules file^> ^<out.dll^> ^<a^> ^<b^> ^<c^> ^<d^> & exit /b 2)
set "RULES=%~f1"
set "OUT=%~f2"
cd /d "%~dp0.."
set "ROOT=%CD%"

if defined VSCMD_VER goto :have_vc
set "VCVARS="
for %%P in (
  "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
) do if not defined VCVARS if exist %%P set "VCVARS=%%~P"
if not defined VCVARS (echo [ERROR] vcvars64.bat not found. & exit /b 1)
call "%VCVARS%" >nul || exit /b 1
cd /d "%ROOT%"
:have_vc

set "W=build\rulespack"
if not exist build mkdir build
if not exist %W% mkdir %W%
copy /y "%RULES%" %W%\rules-payload.bin >nul || exit /b 1
rc /nologo /d SD_RV_A=%3 /d SD_RV_B=%4 /d SD_RV_C=%5 /d SD_RV_D=%6 /i %W% /fo %W%\rulespack.res src\rulespack.rc || exit /b 1
link /nologo /DLL /NOENTRY /MACHINE:X64 /OUT:"%OUT%" %W%\rulespack.res || exit /b 1
del /q %W%\rules-payload.bin
echo [OK] %OUT%
