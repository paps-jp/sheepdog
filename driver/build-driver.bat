@echo off
rem Build sheepdog-sensor.sys for x64 and ARM64, each with its PDB and a version
rem resource (version.h).
rem
rem   build-driver.bat            build both architectures into build\amd64, build\arm64
rem   build-driver.bat analyze    static analysis only (MSVC /analyze + the WDK driver
rem                               rules); writes build\analyze-<arch>.log, exit 1 on a warning
rem   build-driver.bat hostcheck  run the pure logic of driver.c (event ring, registry-place
rem                               list, configuration checks) in user mode. Needs python.
rem                               Loads no driver and opens no device.
setlocal
cd /d "%~dp0"
set "MODE=%~1"

rem --- Windows Kit paths (WDK km headers/libs) ---
set "VER=10.0.26100.0"
set "KIT=C:\Program Files (x86)\Windows Kits\10"
set "INC=%KIT%\Include\%VER%"
if not exist "%INC%\km\ntddk.h" goto :nowdk

rem --- vcvars root candidates (Community preferred, then BuildTools) ---
set "VCROOT="
set "P1=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build"
set "P2=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build"
if exist "%P1%\vcvars64.bat" set "VCROOT=%P1%"
if not defined VCROOT if exist "%P2%\vcvars64.bat" set "VCROOT=%P2%"
if not defined VCROOT goto :novcvars
if not exist "%VCROOT%\vcvarsamd64_arm64.bat" goto :noarm64

if not exist build mkdir build
if not exist build\amd64 mkdir build\amd64
if not exist build\arm64 mkdir build\arm64
if /i "%MODE%"=="hostcheck" goto :hostcheck

rem common compiler / linker switches
set "CFLAGS=/nologo /c /W4 /WX /wd4324 /O2 /GS /Gy /GR- /Zc:wchar_t /utf-8 /Zi /D_WIN64 /D_KERNEL_MODE /DNTDDI_VERSION=0x0A000008 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00"
set "LIBS=ntoskrnl.lib fltmgr.lib wdmsec.lib bufferoverflowfastfailk.lib"
rem /PDBALTPATH: record only the file name of the PDB in the image, not the
rem build machine's path (which would carry the builder's user name).
rem /DRIVER, never /DRIVER:WDM. The WDM mark in the image (DllCharacteristics 0x2000)
rem makes Windows treat a driver that has no AddDevice as one it may not unload:
rem `sc stop` answers 1052 (NOT_STOPPABLE) and `fltmc unload` tears the driver down
rem but leaves the image loaded until the next restart.
rem No in-box driver carries the mark.
set "LFLAGS=/nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry /INTEGRITYCHECK /NODEFAULTLIB /RELEASE /DEBUG /OPT:REF /OPT:ICF /PDBALTPATH:sheepdog-sensor.pdb"
rem static analysis: MSVC's analyzer plus the WDK driver plugins and rule set
set "AFLAGS=/analyze:only /analyze:WX- /analyze:plugin EspXEngine.dll /analyze:plugin "%KIT%\bin\%VER%\x64\WindowsPrefast.dll" /analyze:plugin "%KIT%\bin\%VER%\x64\drivers.dll" /analyze:ruleset "%KIT%\CodeAnalysis\DriverRecommendedRules.ruleset""

rem ============================================================
rem --- x64 (amd64) ---
rem ============================================================
echo [x64] vcvars64
call "%VCROOT%\vcvars64.bat" >nul 2>&1 || exit /b 1
cd /d "%~dp0"
set "ARCH=amd64"
set "ADEF=/D_AMD64_ /DAMD64"
set "MACHINE=X64"
set "KLIB=%KIT%\Lib\%VER%\km\x64"
set "XLIBS="
call :one || exit /b 1

rem ============================================================
rem --- ARM64 (host=x64, target=arm64) ---
rem ============================================================
echo [arm64] vcvarsamd64_arm64
call "%VCROOT%\vcvarsamd64_arm64.bat" >nul 2>&1 || exit /b 1
cd /d "%~dp0"
set "ARCH=arm64"
set "ADEF=/D_ARM64_ /DARM64"
set "MACHINE=ARM64"
set "KLIB=%KIT%\Lib\%VER%\km\arm64"
rem hal.lib: on ARM64 KeGetCurrentIrql is a HAL import (on x64 it is inline)
set "XLIBS=libcntpr.lib hal.lib"
call :one || exit /b 1

exit /b 0

rem ------------------------------------------------------------
rem build (or analyze) one architecture; uses ARCH ADEF MACHINE KLIB XLIBS
rem ------------------------------------------------------------
:one
set "OUT=build\%ARCH%"
if /i "%MODE%"=="analyze" goto :analyze

cl %CFLAGS% %ADEF% /I"%INC%\km" /I"%INC%\shared" /I"%INC%\km\crt" ^
   /Fd:%OUT%\vc.pdb /Fo:%OUT%\driver.obj driver.c
if errorlevel 1 goto :compilefail
rc /nologo /I"%INC%\um" /I"%INC%\shared" /fo %OUT%\sheepdog-sensor.res sheepdog-sensor.rc
if errorlevel 1 goto :compilefail
link %LFLAGS% /MACHINE:%MACHINE% /OUT:%OUT%\sheepdog-sensor.sys /PDB:%OUT%\sheepdog-sensor.pdb ^
   /LIBPATH:"%KLIB%" %LIBS% %XLIBS% %OUT%\driver.obj %OUT%\sheepdog-sensor.res
if errorlevel 1 goto :linkfail
rem the image must not carry the WDM mark (see LFLAGS above)
dumpbin /nologo /headers %OUT%\sheepdog-sensor.sys | findstr /c:"WDM Driver" >nul
if not errorlevel 1 goto :wdmfail
echo [OK] %OUT%\sheepdog-sensor.sys + sheepdog-sensor.pdb
exit /b 0

:analyze
rem the WDK rule set includes MSVC's NativeRecommendedRules.ruleset: say where it is
rem the kit headers are "external": they are parsed but their own warnings are
rem not reported (/analyze:external-), so the log is about driver.c only
cl %CFLAGS% %ADEF% %AFLAGS% /analyze:rulesetdirectory "%VCToolsInstallDir%CodeAnalysis\Rulesets" ^
   /external:W0 /analyze:external- ^
   /external:I"%INC%\km" /external:I"%INC%\shared" /external:I"%INC%\km\crt" ^
   /Fd:%OUT%\vc-analyze.pdb /Fo:%OUT%\driver-analyze.obj driver.c > build\analyze-%ARCH%.log 2>&1
type build\analyze-%ARCH%.log
findstr /r /c:"warning C[0-9]" /c:"error C[0-9]" build\analyze-%ARCH%.log >nul
if not errorlevel 1 goto :analyzefail
echo [OK] analyze %ARCH%: no warnings ^(build\analyze-%ARCH%.log^)
exit /b 0

:hostcheck
call "%VCROOT%\vcvars64.bat" >nul 2>&1 || exit /b 1
cd /d "%~dp0"
if not exist build\host mkdir build\host
python host-check.py build\host\harness.c
if errorlevel 1 goto :hostfail
cl /nologo /W4 /WX /utf-8 /Fe:build\host\harness.exe /Fo:build\host\ build\host\harness.c
if errorlevel 1 goto :hostfail
build\host\harness.exe
if errorlevel 1 goto :hostfail
echo [OK] host check
exit /b 0

:nowdk
echo [ERROR] WDK km headers not found. Install the WDK ^(Microsoft.WindowsWDK.10.0.26100^).
exit /b 1
:novcvars
echo [ERROR] vcvars64.bat not found.
exit /b 1
:noarm64
echo [ERROR] vcvarsamd64_arm64.bat not found. Add MSVC v143 ARM64 build tools in VS Installer.
exit /b 1
:compilefail
echo [ERROR] compile failed.
exit /b 1
:linkfail
echo [ERROR] link failed.
exit /b 1
:wdmfail
echo [ERROR] %OUT%\sheepdog-sensor.sys carries the WDM mark: Windows could not unload it. Link with /DRIVER.
exit /b 1
:hostfail
echo [ERROR] host check failed.
exit /b 1
:analyzefail
echo [ERROR] static analysis reported warnings for %ARCH%. See build\analyze-%ARCH%.log
exit /b 1
