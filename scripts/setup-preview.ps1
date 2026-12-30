# Look at the setup window (src\setup.c) without installing. It makes pictures (PNG) of all the screens in 3 languages,
# and also checks that no text runs out of its box and that you cannot go on without agreeing.
#
#   .\scripts\setup-preview.ps1                 # writes to build\setup-preview
#   .\scripts\setup-preview.ps1 -OutDir d
#
# It may be run on a PC where sheepdog itself is installed: the code for installing, registering, services, the driver
# and the network is not in this program (see the top of tests\ui\setup_preview.c).
[CmdletBinding()]
param([string]$OutDir)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Root 'build\setup-preview' }
$null = New-Item -ItemType Directory -Force $OutDir
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
Get-ChildItem -LiteralPath $OutDir -File | Where-Object { $_.Extension -in '.bmp', '.png' } | Remove-Item -Force

$vc = foreach ($e in 'Program Files', 'Program Files (x86)') {
    foreach ($k in 'Community', 'BuildTools', 'Professional', 'Enterprise') {
        "C:\$e\Microsoft Visual Studio\2022\$k\VC\Auxiliary\Build\vcvars64.bat"
    }
}
$vc = $vc | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $vc) { throw 'vcvars64.bat が見つかりません (build.bat と同じ道具が要ります)。' }
$bat = Join-Path $OutDir 'build.bat'
@"
@echo off
call "$vc" >nul || exit /b 1
cd /d "$Root"
rc /nologo /d SD_GUI /fo "$OutDir\p.res" src\sheepdog.rc || exit /b 1
cl /nologo /W4 /O1 /MT /std:c11 /utf-8 /D_CRT_SECURE_NO_WARNINGS /wd4005 /Fe:"$OutDir\setup_preview.exe" /Fo:"$OutDir\\" tests\ui\setup_preview.c src\lang.c src\trayicon.c "$OutDir\p.res" /link /MANIFEST:EMBED user32.lib gdi32.lib advapi32.lib shell32.lib || exit /b 1
"@ | Set-Content -LiteralPath $bat -Encoding ascii
& $env:ComSpec /c "`"$bat`""
if ($LASTEXITCODE -ne 0) { throw 'ビルドに失敗しました。' }
& (Join-Path $OutDir 'setup_preview.exe') $OutDir
$code = $LASTEXITCODE
Add-Type -AssemblyName System.Drawing
Get-ChildItem -LiteralPath $OutDir -Filter *.bmp | ForEach-Object {
    $i = [Drawing.Image]::FromFile($_.FullName)
    $i.Save([IO.Path]::ChangeExtension($_.FullName, '.png'), [Drawing.Imaging.ImageFormat]::Png)
    $i.Dispose()
    Remove-Item -LiteralPath $_.FullName
}
"$((Get-ChildItem -LiteralPath $OutDir -Filter *.png).Count) 枚: $OutDir"
exit $code
