@echo off
rem Builds the part that Windows loads into PowerShell (src\gate.c), once for programs of 64 bits and
rem once for those of 32:  build\sheepdog-gate-1.dll  build\sheepdog-gate-1-x86.dll
rem   build-gate.bat            both (build.bat calls it)
rem   build-gate.bat x64|x86    one of them
rem Each runs in a shell of its own: the compiler's settings for the two do not mix.
setlocal
if not "%~1"=="" goto :one
cmd /c call "%~f0" x64 || exit /b 1
cmd /c call "%~f0" x86 || exit /b 1
exit /b 0

:one
cd /d "%~dp0.."
set "ROOT=%CD%"
set "VCALL="
for %%P in (
  "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat"
  "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvarsall.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvarsall.bat"
) do if not defined VCALL if exist %%P set "VCALL=%%~P"
if not defined VCALL (echo [ERROR] vcvarsall.bat not found. & exit /b 1)
set "NAME=sheepdog-gate-1"
set "MORE=/CETCOMPAT"
set "RCD="
if /i "%~1"=="x86" set "NAME=sheepdog-gate-1-x86"
if /i "%~1"=="x86" set "MORE=/SAFESEH"
if /i "%~1"=="x86" set "RCD=/d SD_GATE_X86"
call "%VCALL%" %~1 >nul || exit /b 1
cd /d "%ROOT%"
set "W=build\gate-%~1"
if not exist build mkdir build
if not exist %W% mkdir %W%
rc /nologo /d SD_GATE %RCD% /fo %W%\gate.res src\sheepdog.rc || exit /b 1
cl /nologo /W4 /O2 /MT /guard:cf /std:c11 /utf-8 /LD /Fo:%W%\ /Fe:%W%\%NAME%.dll src\gate.c %W%\gate.res ^
   /link /NOIMPLIB /NOEXP /guard:cf %MORE% /DEPENDENTLOADFLAG:0x800 /EXPORT:DllGetClassObject,PRIVATE /EXPORT:DllCanUnloadNow,PRIVATE advapi32.lib ole32.lib || exit /b 1
copy /y %W%\%NAME%.dll build\%NAME%.dll >nul || exit /b 1
echo [OK] build\%NAME%.dll
