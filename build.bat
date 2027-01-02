@echo off
setlocal
rem run from this script's own directory so src\*.c resolve regardless of caller CWD
cd /d "%~dp0"
set "ROOT=%~dp0"

rem --- locate vcvars64.bat across common VS 2022 editions ---
set "VCVARS="
for %%P in (
  "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
) do if not defined VCVARS if exist %%P set "VCVARS=%%~P"

if not defined VCVARS (
    echo [ERROR] vcvars64.bat not found. Install the "Desktop development with C++"
    echo         workload, or: winget install Microsoft.VisualStudio.2022.BuildTools
    exit /b 1
)

call "%VCVARS%" >nul || exit /b 1
rem vcvars may change directory; return to the project root
cd /d "%ROOT%"

if not exist build mkdir build

set "SD_LIBS=wevtapi.lib advapi32.lib winhttp.lib crypt32.lib shell32.lib user32.lib gdi32.lib ws2_32.lib wtsapi32.lib fwpuclnt.lib wintrust.lib bcrypt.lib version.lib ole32.lib oleaut32.lib wuguid.lib wbemuuid.lib"
rem imported DLLs are looked for in System32 only, never beside the exe (setup runs
rem elevated out of a folder a user unpacked): LOAD_LIBRARY_SEARCH_SYSTEM32
set "SD_LINK=/MANIFEST:EMBED /DEPENDENTLOADFLAG:0x800"

rem icon + version info, one .res per exe (see src\sheepdog.rc)
rem the table of makers of network devices is put in when it is there (tools\oui_build.py makes it)
set "SD_RCOUI="
if exist rules\oui.bin set "SD_RCOUI=/d SD_HAVE_OUI"
rc /nologo %SD_RCOUI% /fo build\sheepdog.res src\sheepdog.rc || exit /b 1
rc /nologo /d SD_GUI /fo build\sheepdogw.res src\sheepdog.rc || exit /b 1

rem note: _CRT_SECURE_NO_WARNINGS is defined per-source-file (self-contained sources)
cl /nologo /W4 /O2 /MT /std:c11 /utf-8 ^
   /Fe:build\sheepdog.exe /Fo:build\ ^
   src\main.c src\service.c src\sysmon.c src\xmlscan.c src\rules.c src\detect.c src\modules.c src\who.c src\icons.c src\event.c src\util.c src\lang.c src\sink.c ^
   src\http.c src\state.c src\enroll.c src\upload.c src\tray.c src\trayicon.c src\traymenu.c src\pagewin.c src\netdev.c src\netblock.c src\netpolicy.c src\credwatch.c src\capuse.c src\screens.c src\progseen.c src\share.c src\purpose.c src\hidden.c src\scripts.c src\gatekeep.c src\manyfiles.c src\scriptlook.c src\psread.c src\localui.c src\ksource.c src\response.c src\isolate.c ^
   src\status.c src\journal.c src\vault.c src\autoruns.c src\fileicon.c src\stops.c src\ask.c src\live.c src\recent.c src\posture.c src\apps.c src\update.c src\verify.c src\device.c src\setup.c src\install.c build\sheepdog.res ^
   /link %SD_LINK% %SD_LIBS%

if errorlevel 1 (
    echo [ERROR] build failed.
    exit /b 1
)
echo [OK] build\sheepdog.exe

rem what Windows loads into PowerShell (src\gate.c), for programs of 64 and of 32 bits
call "%ROOT%scripts\build-gate.bat" || (echo [ERROR] build failed. & exit /b 1)

rem Same objects linked for the Windows subsystem: no console window when the
rem tray starts at login or when someone double-clicks setup.
link /nologo /OUT:build\sheepdogw.exe /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup %SD_LINK% ^
   build\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\who.obj build\icons.obj ^
   build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj ^
   build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\capuse.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\manyfiles.obj build\scriptlook.obj build\psread.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj ^
   build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj build\sheepdogw.res %SD_LIBS%

if errorlevel 1 (
    echo [ERROR] build of sheepdogw.exe failed.
    exit /b 1
)
echo [OK] build\sheepdogw.exe
