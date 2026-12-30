@echo off
rem Test use only, inside a virtual machine: start the setup window against a
rem plain-http management server (the development server on another PC).
rem   setup-vm.cmd http://192.0.2.10:8099
rem Never hand this file to an organization: registration over http is not safe.
setlocal
if "%~1"=="" goto usage
set "PKG="
for /d %%d in ("%~dp0sheepdog-*") do if exist "%%d\sheepdogw.exe" set "PKG=%%d"
if not defined PKG goto nopkg
start "" "%PKG%\sheepdogw.exe" setup --allow-http --server "%~1"
exit /b 0
:usage
echo usage: setup-vm.cmd http://HOST:8099
exit /b 1
:nopkg
echo sheepdogw.exe not found. Put this file beside the unpacked sheepdog-... folder.
exit /b 1
