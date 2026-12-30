@echo off
rem Builds sheepdog-setup.exe (src\setupstub.c) around a package made by make-setup-exe.ps1.
rem   build-setup.bat <payload.bin> <out.exe>
rem Called by scripts\make-setup-exe.ps1; not meant to be run by hand.
rem Compiles only the stub: build\sheepdog.exe and build\sheepdogw.exe are not touched
rem (they may already be signed).
setlocal
if "%~2"=="" (echo usage: build-setup.bat ^<payload.bin^> ^<out.exe^> & exit /b 2)
set "PAYLOAD=%~f1"
set "OUT=%~f2"
cd /d "%~dp0.."
set "ROOT=%CD%"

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

set "W=build\setup"
if not exist build mkdir build
if not exist %W% mkdir %W%
copy /y "%PAYLOAD%" %W%\setup-payload.bin >nul || exit /b 1

rem icon + version info + the package (src\sheepdog.rc, SD_SETUP)
rc /nologo /d SD_SETUP /i %W% /fo %W%\setup.res src\sheepdog.rc || exit /b 1

rem imported DLLs come from System32 only, never from beside the exe: this file is opened,
rem with rights, from a Downloads folder (LOAD_LIBRARY_SEARCH_SYSTEM32)
cl /nologo /W4 /O2 /MT /std:c11 /utf-8 /Fo:%W%\ /Fe:"%OUT%" src\setupstub.c %W%\setup.res ^
   /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /DEPENDENTLOADFLAG:0x800 || exit /b 1
del /q %W%\setup-payload.bin
echo [OK] %OUT%
