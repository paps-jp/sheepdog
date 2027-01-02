@echo off
setlocal
rem Agent tests that run without Administrator and change nothing on the PC
rem outside a scratch folder under %TEMP% and a throw-away key under HKCU:
rem   state_test     where this PC's API key is kept (src\state.c)
rem   sink_test      the local alert file does not grow without limit (src\sink.c)
rem   rules_test     a rule that cannot be read exactly is left out, never loaded in part (src\rules.c)
rem   isolate_test   host isolation, against a stand-in for the Windows filter engine (src\isolate.c)
rem   install_test   replacing files in use, closing data\, removing the folder (src\install.c)
rem   upload_test    an alert leaves the queue only when the server has it (src\upload.c)
rem   localui_test   what the tray answers the local page: the state as JSON, the page's files, which requests it takes
rem                  (src\localui.c, src\live.c, src\recent.c). What the page says is in tests\run-ui-tests.bat (node).
rem   update_test    what is taken as an update and what is refused (src\update.c, src\verify.c)
rem   apps_test      which programs are running, who made them, when each was first seen (src\apps.c, src\verify.c)
rem   netdev_test    the devices on the PC's network: which one is new, the record, the maker, the detection (src\netdev.c)
rem   credwatch_test which program reads the files a browser keeps passwords in: who is left out, one sweep, the rules (src\credwatch.c)
rem   progseen_test  every program handed to the rules once, with its maker and what it calls itself (src\progseen.c)
rem   hidden_test    text that cannot be seen: in a command, in files just written, in a folder just renamed (src\hidden.c)
rem   scripts_test   how many scripts Windows shows the antivirus: one event, the file, a session taken over (src\scripts.c)
rem   gate_test      a script before it runs: asked, answered, nobody there, too late, many at once; what Windows is told (src\gate.c src\gatekeep.c)
rem   manyfiles_test many documents renamed or replaced by one program: which names count, is the document gone, is the file scrambled (src\manyfiles.c)
rem   psread_test    what in a PowerShell script runs, and what is only text (src\psread.c; against real scripts: scripts\vm-psread.ps1)
rem   capuse_test    which programs use the camera or the microphone: what a tray may say, what is remembered (src\capuse.c)
rem   screens_test   which programs capture the screen: what is taken from the trace of Windows (src\screens.c)
rem   journal_test   the record of the last days: a line, which events, the size and the days, the fingerprint, an asking (src\journal.c)
rem   vault_test     files put away: what is taken and what is refused, back as it was, never through a link (src\vault.c)
rem   autoruns_test  what starts by itself: found with its program, Windows' own left out, off and on again (src\autoruns.c)
rem   netblock_test  devices this PC is not to talk with, against a stand-in for the Windows filter engine (src\netblock.c)
rem   netpolicy_test what to do about devices nobody has vouched for, with netblock.c under it (src\netpolicy.c)
rem   stops_test     programs a person does not want to start, what the page may ask for and what it is refused (src\stops.c src\ask.c)
rem   who_test       what a detection says about the programs it names; the programs' pictures for the contact (src\who.c src\icons.c)
rem   start_test     registering on a page, in the setup window: the secret, the page's address, asking whether it is done, what was agreed to (src\enroll.c)
rem   setupstub_test the one-file installer: code in the file name, the package inside (src\setupstub.c)
rem   dllplant_test  a DLL planted beside the exe is not loaded
rem They never install anything, never talk to the kernel sensor and never
rem touch the network (localui_test asks itself for the page, on 127.0.0.1 only). Usage (from anywhere):  tests\run-agent-tests.bat [build]
cd /d "%~dp0.."

rem ".\": a shell with NoDefaultCurrentDirectoryInExePath set does not look in the current folder
call .\build.bat
if errorlevel 1 exit /b 1

set "VCVARS="
for %%P in (
  "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
) do if not defined VCVARS if exist %%P set "VCVARS=%%~P"
if not defined VCVARS goto :novc
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0.."

set "T=build\tests"
if not exist "%T%" mkdir "%T%"
rem the rules the PCs get (rules\sheepdog.rules, and the ones that are kept apart where they are there)
set "RULES=build\all\sheepdog.rules"
python tools\rules_all.py "%RULES%" >nul || exit /b 1
set "CL_T=cl /nologo /W3 /O2 /MT /std:c11 /utf-8 /D_CRT_SECURE_NO_WARNINGS /Isrc /c"
set "LIBS=wevtapi.lib advapi32.lib winhttp.lib crypt32.lib shell32.lib user32.lib gdi32.lib ws2_32.lib wtsapi32.lib fwpuclnt.lib wintrust.lib bcrypt.lib version.lib ole32.lib oleaut32.lib wuguid.lib wbemuuid.lib"
set "LOG=%T%\build.log"

rem the product's main(), renamed, so the other objects link without it running
%CL_T% /Dmain=sd_real_main /Fo%T%\main.obj src\main.c >"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\state_test.obj tests\agent\state_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\state_test.exe %T%\state_test.obj advapi32.lib crypt32.lib >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\sink_test.obj tests\agent\sink_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\sink_test.exe %T%\sink_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\rules_test.obj tests\agent\rules_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\rules_test.exe %T%\rules_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem isolation with the filter engine replaced by a stand-in: it must not link the real response.obj either
%CL_T% /Fo%T%\isolate_test.obj tests\agent\isolate_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\isolate_test.exe %T%\isolate_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\install_test.obj tests\agent\install_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\install_test.exe %T%\install_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem the uploader with http.c replaced by a server the test plays
%CL_T% /Fo%T%\upload_test.obj tests\agent\upload_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\upload_test.exe %T%\upload_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\state.obj build\enroll.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem what the agent makes of the driver's events; the calls that reach the driver are replaced in the test
%CL_T% /Fo%T%\ksource_test.obj tests\agent\ksource_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\ksource_test.exe %T%\ksource_test.obj %T%\main.obj build\sink.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem the local page and its counts; localui.c is read into the test, so its object is left out
rem (build\sheepdog.res carries the page's files, ui\*, which the test reads back out of its own exe)
%CL_T% /Fo%T%\localui_test.obj tests\agent\localui_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\localui_test.exe %T%\localui_test.obj build\sheepdog.res %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem what is taken as an update: the checks, against stand-in files (%T%\fx). The ones
rem that need a signature Windows accepts run in the test VM, which signs the stand-ins.
%CL_T% /Fo%T%\update_test.obj tests\agent\update_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\update_test.exe %T%\update_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
if not exist %T%\fx mkdir %T%\fx
%CL_T% /Fo%T%\fx\fixture_exe.obj tests\agent\fixture_exe.c >>"%LOG%" 2>&1 || goto :buildfail
rc /nologo /d FX_SETUP /d FX_A=9 /d FX_B=9 /d FX_C=9 /fo %T%\fx\setup.res tests\agent\fixture.rc >>"%LOG%" 2>&1 || goto :buildfail
rc /nologo /d FX_SETUP /d FX_A=0 /d FX_B=0 /d FX_C=1 /fo %T%\fx\setup-old.res tests\agent\fixture.rc >>"%LOG%" 2>&1 || goto :buildfail
rc /nologo /d FX_A=9 /d FX_B=9 /d FX_C=9 /fo %T%\fx\other.res tests\agent\fixture.rc >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\fx\fx-setup.exe %T%\fx\fixture_exe.obj %T%\fx\setup.res >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\fx\fx-setup-old.exe %T%\fx\fixture_exe.obj %T%\fx\setup-old.res >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\fx\fx-other.exe %T%\fx\fixture_exe.obj %T%\fx\other.res >>"%LOG%" 2>&1 || goto :buildfail
rem rules packs, through the script a release uses: the real rules as issue 2099.1.1.1, a pack
rem with nothing usable inside, and one whose label (2099.1.1.3) is not what its rules say
python tests\agent\make_rules_fixtures.py "%RULES%" %T%\fx >>"%LOG%" 2>&1 || goto :buildfail
call scripts\build-rules-pack.bat %T%\fx\rules-2099.txt %T%\fx\fx-rules.dll 2099 1 1 1 >>"%LOG%" 2>&1 || goto :buildfail
call scripts\build-rules-pack.bat %T%\fx\rules-empty.txt %T%\fx\fx-rules-empty.dll 2099 1 1 2 >>"%LOG%" 2>&1 || goto :buildfail
call scripts\build-rules-pack.bat %T%\fx\rules-2099.txt %T%\fx\fx-rules-mislabel.dll 2099 1 1 3 >>"%LOG%" 2>&1 || goto :buildfail
rem the list of running programs: apps.c and verify.c are read into the test, so their objects are left out
%CL_T% /Fo%T%\apps_test.obj tests\agent\apps_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\apps_test.exe %T%\apps_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\update.obj build\device.obj build\setup.obj build\install.obj build\sheepdog.res %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem the devices on the network: netdev.c is read into the test, so its object is left out
%CL_T% /Fo%T%\netdev_test.obj tests\agent\netdev_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\netdev_test.exe %T%\netdev_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\credwatch_test.obj tests\agent\credwatch_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\credwatch_test.exe %T%\credwatch_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\screens.obj build\progseen.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\capuse_test.obj tests\agent\capuse_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\capuse_test.exe %T%\capuse_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\screens_test.obj tests\agent\screens_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\screens_test.exe %T%\screens_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\capuse.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\manyfiles_test.obj tests\agent\manyfiles_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\manyfiles_test.exe %T%\manyfiles_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\capuse.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\hidden_test.obj tests\agent\hidden_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\hidden_test.exe %T%\hidden_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\capuse.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\scripts_test.obj tests\agent\scripts_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\scripts_test.exe %T%\scripts_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\capuse.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem the part in PowerShell and the service's side of it: gate.c and gatekeep.c are read into the test
%CL_T% /Fo%T%\gate_test.obj tests\agent\gate_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\gate_test.exe %T%\gate_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\scriptlook.obj build\psread.obj build\capuse.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\psread_test.obj tests\agent\psread_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\psread_test.exe %T%\psread_test.obj >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\progseen_test.obj tests\agent\progseen_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\progseen_test.exe %T%\progseen_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\screens.obj build\manyfiles.obj build\capuse.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\netdev.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem the record of the last days: journal.c is read into the test, so its object is left out
%CL_T% /Fo%T%\journal_test.obj tests\agent\journal_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\journal_test.exe %T%\journal_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem files put away: vault.c is read into the test, so its object is left out
%CL_T% /Fo%T%\vault_test.obj tests\agent\vault_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\vault_test.exe %T%\vault_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem what starts by itself: autoruns.c is read into the test, so its object is left out
%CL_T% /Fo%T%\autoruns_test.obj tests\agent\autoruns_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\autoruns_test.exe %T%\autoruns_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\vault.obj build\fileicon.obj build\stops.obj build\ask.obj build\journal.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem programs that are not to start, and the pipe the page asks over: stops.c and ask.c are read into the test
%CL_T% /Fo%T%\stops_test.obj tests\agent\stops_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\stops_test.exe %T%\stops_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\journal.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem devices this PC is not to talk with, against the stand-in for the filter engine: netblock.c is read into the test
%CL_T% /Fo%T%\netblock_test.obj tests\agent\netblock_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\netblock_test.exe %T%\netblock_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\stops.obj build\ask.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\journal.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem ...and the rule about unknown devices: netpolicy.c and netblock.c are read into the test
%CL_T% /Fo%T%\netpolicy_test.obj tests\agent\netpolicy_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\netpolicy_test.exe %T%\netpolicy_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\stops.obj build\ask.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\journal.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem what is added to a detection, and the programs' pictures: who.c and icons.c are read into the test
%CL_T% /Fo%T%\who_test.obj tests\agent\who_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\who_test.exe %T%\who_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\enroll.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\start_test.obj tests\agent\start_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\start_test.exe %T%\start_test.obj %T%\main.obj build\service.obj build\sysmon.obj build\xmlscan.obj build\rules.obj build\detect.obj build\modules.obj build\manyfiles.obj build\capuse.obj build\netblock.obj build\netpolicy.obj build\credwatch.obj build\screens.obj build\progseen.obj build\share.obj build\purpose.obj build\hidden.obj build\scripts.obj build\gatekeep.obj build\scriptlook.obj build\psread.obj build\who.obj build\icons.obj build\event.obj build\util.obj build\lang.obj build\sink.obj build\http.obj build\state.obj build\upload.obj build\tray.obj build\trayicon.obj build\traymenu.obj build\pagewin.obj build\netdev.obj build\localui.obj build\ksource.obj build\response.obj build\isolate.obj build\status.obj build\journal.obj build\vault.obj build\autoruns.obj build\fileicon.obj build\stops.obj build\ask.obj build\live.obj build\recent.obj build\posture.obj build\apps.obj build\update.obj build\verify.obj build\device.obj build\setup.obj build\install.obj %LIBS% >>"%LOG%" 2>&1 || goto :buildfail
rem the one-file installer, without its main (plain Win32: it links none of the agent)
%CL_T% /Fo%T%\setupstub_test.obj tests\agent\setupstub_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\setupstub_test.exe %T%\setupstub_test.obj >>"%LOG%" 2>&1 || goto :buildfail
%CL_T% /Fo%T%\dllplant_test.obj tests\agent\dllplant_test.c >>"%LOG%" 2>&1 || goto :buildfail
link /nologo /OUT:%T%\dllplant_test.exe %T%\dllplant_test.obj >>"%LOG%" 2>&1 || goto :buildfail
cl /nologo /LD /MT /Fo%T%\fake_dll.obj /Fe:%T%\fake.dll tests\agent\fake_dll.c >>"%LOG%" 2>&1 || goto :buildfail

rem "build": stop here, to run the tests somewhere else (a PC that has sheepdog installed
rem runs them in the test VM: scripts\vm-agent-tests.ps1)
if /i "%~1"=="build" (
    echo [OK] agent tests built in %T%
    exit /b 0
)

set "SCRATCH=%TEMP%\sheepdog-agent-tests-%RANDOM%"
mkdir "%SCRATCH%"
set FAILED=0
rem not "if errorlevel 1": a test that crashes exits with a negative code, which that form does not see
%T%\state_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\sink_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\rules_test.exe "%SCRATCH%" "%RULES%" 2>"%T%\rules_test.log"
if not "%errorlevel%"=="0" set FAILED=1
%T%\isolate_test.exe 2>"%T%\isolate_test.log"
if not "%errorlevel%"=="0" set FAILED=1
%T%\install_test.exe "%SCRATCH%" build\sheepdog.exe build\sheepdogw.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\upload_test.exe "%SCRATCH%" 2>"%T%\upload_test.log"
if not "%errorlevel%"=="0" set FAILED=1
%T%\ksource_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\localui_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\update_test.exe "%SCRATCH%" "%CD%\%T%\fx"
if not "%errorlevel%"=="0" set FAILED=1
%T%\apps_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\netdev_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\credwatch_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\capuse_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\screens_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\hidden_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\psread_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\scripts_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\manyfiles_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\gate_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\progseen_test.exe "%SCRATCH%" "%RULES%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\journal_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\vault_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\autoruns_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\stops_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\netblock_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\netpolicy_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\who_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\start_test.exe
if not "%errorlevel%"=="0" set FAILED=1
%T%\setupstub_test.exe "%SCRATCH%"
if not "%errorlevel%"=="0" set FAILED=1
%T%\dllplant_test.exe "%SCRATCH%" "%CD%\build\sheepdog.exe" "%CD%\build\sheepdogw.exe" "%CD%\%T%\fake.dll"
if not "%errorlevel%"=="0" set FAILED=1
rmdir "%SCRATCH%" 2>nul

if "%FAILED%"=="1" goto :failed
echo ALL AGENT TESTS PASSED
exit /b 0

:failed
echo [FAILED] at least one agent test failed (see above).
exit /b 1
:buildfail
echo [ERROR] a test did not build:
type "%LOG%"
exit /b 1
:novc
echo [ERROR] vcvars64.bat not found (see build.bat).
exit /b 1
