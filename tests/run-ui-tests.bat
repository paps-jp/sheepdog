@echo off
setlocal
rem The page of the PC itself (ui\): what it says in each state, and that nothing in its files
rem could turn a name into markup. Needs only node (no build, no browser, nothing of sheepdog
rem running), so it may run anywhere - also on a PC that has sheepdog installed.
rem Usage (from anywhere):  tests\run-ui-tests.bat
cd /d "%~dp0.."
where node >nul 2>nul || (echo [ERROR] node is not on the PATH. & exit /b 1)
node --test ui\test\view.test.js ui\test\files.test.js ui\test\lang.test.js
if errorlevel 1 (echo [FAILED] the page's tests failed. & exit /b 1)
echo ALL UI TESTS PASSED
