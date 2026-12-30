<#
  Makes the files to submit to Partner Center (attestation signing).

  x64 and ARM64 are submitted as separate Products, so it makes 2 cabs:
      package\<version>\sheepdog-sensor-<version>-x64.cab
      package\<version>\sheepdog-sensor-<version>-arm64.cab
  Contents of each (nothing directly in the root):
      sheepdog-sensor\sheepdog-sensor.inf   an INF for that architecture only
      sheepdog-sensor\sheepdog-sensor.sys
      sheepdog-sensor\sheepdog-sensor.pdb   for automatic crash analysis

  What this script does not do:
    - EV signing of the cab . It shows the signtool command at the end.
    - Submitting to Partner Center.
    - Loading the driver. Administrator rights are not needed. The state of this PC does not change.

  Usage (in the driver folder, in a normal PowerShell):
      .\make-submission.ps1              builds, then makes the files
      .\make-submission.ps1 -SkipBuild   uses what is in build\ as is
      .\make-submission.ps1 -Arch x64    makes only the x64 cab (to submit only the one that has been checked)

  Then sign the cab with the EV certificate, and submit it at Partner Center (attestation signing).
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [ValidateSet('both', 'x64', 'arm64')]
    [string]$Arch = 'both',
    [string]$OutRoot
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutRoot) { $OutRoot = Join-Path $here 'package' }   # in .gitignore

function Fail($msg) { Write-Host "[NG] $msg" -ForegroundColor Red; exit 1 }
function Ok($msg)   { Write-Host "[OK] $msg" -ForegroundColor Green }

# ---- 1) Version: version.h is the source. DriverVer in the INF must match it ----
$vh = Get-Content (Join-Path $here 'version.h') -Raw
$parts = foreach ($k in 'MAJOR', 'MINOR', 'BUILD', 'REV') {
    if ($vh -match "#define\s+SD_DRV_VER_$k\s+(\d+)") { $Matches[1] } else { Fail "version.h に SD_DRV_VER_$k が無い" }
}
$version = $parts -join '.'
if ($vh -notmatch ('#define\s+SD_DRV_VER_STR\s+"' + [regex]::Escape($version) + '"')) {
    Fail "version.h の SD_DRV_VER_STR が $version と合っていない"
}
$infSrc = Join-Path $here 'sheepdog-sensor.inf'
$infText = [IO.File]::ReadAllText($infSrc, [Text.Encoding]::UTF8)
# Keep the INF ASCII only (Windows reads UTF-8 without a BOM as ANSI)
if ($infText -match '[^\x00-\x7F]') { Fail 'INF に ASCII 以外の文字がある' }
if ($infText -notmatch 'DriverVer\s*=\s*(\d{2})/(\d{2})/(\d{4})\s*,\s*([\d.]+)') { Fail 'INF に DriverVer が無い' }
if ($Matches[4] -ne $version) { Fail "INF の DriverVer ($($Matches[4])) が version.h ($version) と違う" }
$infDate = Get-Date -Year $Matches[3] -Month $Matches[1] -Day $Matches[2]
# Partner Center refuses a DriverVer later than the date on its side (22.9.7 postdated DriverVer). In the
# morning in Japan it is still the day before there. Only let through a date that has been reached everywhere in the world (up to the date 12 hours behind UTC).
$earliestToday = [DateTime]::UtcNow.AddHours(-12).Date
if ($infDate.Date -gt $earliestToday) { Fail "INF の DriverVer の日付 ($($infDate.ToString('yyyy-MM-dd'))) が、世界のどこかではまだ未来 (いちばん遅い地域の今日は $($earliestToday.ToString('yyyy-MM-dd')))。Partner Center が断る。日付を戻す" }
Ok "版 $version (INF の日付 $($infDate.ToString('yyyy-MM-dd')))"

# ---- 2) Build ----
if (-not $SkipBuild) {
    Write-Host '[*] build-driver.bat ...'
    & cmd.exe /c "`"$(Join-Path $here 'build-driver.bat')`""
    if ($LASTEXITCODE -ne 0) { Fail 'ビルドに失敗した' }
}

# ---- 3) Examine the .sys files ----
# Only reads the PE header. Does not load or run them.
function Read-PeInfo([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ([Text.Encoding]::ASCII.GetString($b, $pe, 2) -ne 'PE') { throw "PE ではない: $path" }
    $nsec = [BitConverter]::ToUInt16($b, $pe + 6)
    $optSize = [BitConverter]::ToUInt16($b, $pe + 20)
    $opt = $pe + 24
    $sections = @()
    $sh = $opt + $optSize
    for ($i = 0; $i -lt $nsec; $i++) {
        $o = $sh + 40 * $i
        $sections += [pscustomobject]@{
            Name  = ([Text.Encoding]::ASCII.GetString($b, $o, 8)).TrimEnd([char]0)
            Flags = [BitConverter]::ToUInt32($b, $o + 36)
        }
    }
    [pscustomobject]@{
        Machine          = [BitConverter]::ToUInt16($b, $pe + 4)
        SectionAlignment = [BitConverter]::ToUInt32($b, $opt + 32)
        Subsystem        = [BitConverter]::ToUInt16($b, $opt + 68)
        DllCharacteristics = [BitConverter]::ToUInt16($b, $opt + 70)
        Sections         = $sections
        Text             = [Text.Encoding]::ASCII.GetString($b)
    }
}

$archs = @(
    @{ Name = 'x64';   Dir = 'amd64'; Machine = 0x8664; Keep = 'amd64'; Drop = 'arm64' },
    @{ Name = 'arm64'; Dir = 'arm64'; Machine = 0xAA64; Keep = 'arm64'; Drop = 'amd64' }
)
# -Arch can limit it to one. The cab that is not made is not left behind either (so that an old one is not submitted by mistake)
if ($Arch -ne 'both') { $archs = @($archs | Where-Object { $_.Name -eq $Arch }) }
foreach ($a in $archs) {
    $sys = Join-Path $here "build\$($a.Dir)\sheepdog-sensor.sys"
    $pdb = Join-Path $here "build\$($a.Dir)\sheepdog-sensor.pdb"
    foreach ($f in $sys, $pdb) { if (-not (Test-Path $f)) { Fail "無い: $f (先に build-driver.bat)" } }

    $fv = (Get-Item $sys).VersionInfo.FileVersion
    if ($fv -ne $version) { Fail "$($a.Name): .sys の版 ($fv) が $version と違う。ビルドし直す" }
    if ([Math]::Abs(((Get-Item $sys).LastWriteTime - (Get-Item $pdb).LastWriteTime).TotalSeconds) -gt 120) {
        Fail "$($a.Name): .sys と .pdb の時刻が離れている。同じビルドのものではない"
    }

    $pe = Read-PeInfo $sys
    if ($pe.Machine -ne $a.Machine) { Fail "$($a.Name): アーキテクチャが違う (0x$('{0:X4}' -f $pe.Machine))" }
    if ($pe.Subsystem -ne 1) { Fail "$($a.Name): NATIVE サブシステムではない" }
    # Of the conditions for loading under memory integrity (HVCI), the ones that can be seen in the file
    if (-not ($pe.DllCharacteristics -band 0x0100)) { Fail "$($a.Name): NX 互換 (/NXCOMPAT) が付いていない" }
    if (-not ($pe.DllCharacteristics -band 0x0080)) { Fail "$($a.Name): /INTEGRITYCHECK が付いていない" }
    if ($pe.SectionAlignment -lt 0x1000) { Fail "$($a.Name): セクションの整列が 4KB 未満" }
    # With the WDM mark (/DRIVER:WDM), Windows cannot stop this driver (sc stop gives 1052, and it stays until a restart)
    if ($pe.DllCharacteristics -band 0x2000) { Fail "$($a.Name): WDM の印が付いている。/DRIVER でリンクし直す (build-driver.bat)" }
    foreach ($s in $pe.Sections) {
        $w = [bool]($s.Flags -band 0x80000000L); $x = [bool]($s.Flags -band 0x20000000L)
        if ($w -and $x) { Fail "$($a.Name): セクション $($s.Name) が書き込み可かつ実行可 (HVCI で読み込めない)" }
    }
    # Do not leave the folder name of the person who built it in the release files
    if ($pe.Text -match '(?i)[A-Z]:\\Users\\') { Fail "$($a.Name): .sys の中にビルド機のパスが残っている (/PDBALTPATH を確かめる)" }
    Ok "$($a.Name): .sys $fv / PDB あり / HVCI の静的条件 / パスの混入なし"
}

# ---- 4) INF for each architecture ----
# The original INF has both x64 and ARM64. The Products are separate, so drop the section of the other one.
function Get-ArchInf([string]$text, [string]$drop) {
    $out = New-Object System.Collections.Generic.List[string]
    $skip = $false
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -match '^\s*\[([^\]]+)\]') {
            $skip = $Matches[1] -match "(?i)\.(NT)?$drop(\.|$)"
        }
        if (-not $skip) { $out.Add($line) }
    }
    ($out -join "`r`n").TrimEnd() + "`r`n"
}

$infverif = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Tools' -Recurse -Filter infverif.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1

# Use the Windows ones even if another expand / makecab is in PATH
$makecab = Join-Path $env:SystemRoot 'System32\makecab.exe'
$expand  = Join-Path $env:SystemRoot 'System32\expand.exe'

$outDir = Join-Path $OutRoot $version
if (Test-Path $outDir) {
    # Delete only what this script makes (leave signed\ and so on)
    Get-ChildItem $outDir -Filter 'sheepdog-sensor-*.cab' | Remove-Item -Force
    foreach ($d in 'stage-x64', 'stage-arm64') {
        $p = Join-Path $outDir $d
        if (Test-Path $p) { Remove-Item $p -Recurse -Force }
    }
}
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$made = @()
foreach ($a in $archs) {
    $stage = Join-Path $outDir "stage-$($a.Name)"
    $pkg = Join-Path $stage 'sheepdog-sensor'
    New-Item -ItemType Directory -Force -Path $pkg | Out-Null

    $inf = Join-Path $pkg 'sheepdog-sensor.inf'
    [IO.File]::WriteAllText($inf, (Get-ArchInf $infText $a.Drop), [Text.Encoding]::ASCII)
    $check = Get-Content $inf -Raw
    if ($check -match "(?i)\.(NT)?$($a.Drop)") { Fail "$($a.Name): INF に $($a.Drop) の節が残っている" }
    if ($check -notmatch "(?i)\[DefaultInstall\.NT$($a.Keep)\]") { Fail "$($a.Name): INF に自分の DefaultInstall が無い" }
    if ($infverif) {
        $r = & $infverif.FullName /v $inf 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or $r -notmatch 'INF is VALID') { Write-Host $r; Fail "$($a.Name): InfVerif が INF を通さなかった" }
    } else {
        Write-Host "[!] infverif.exe が無いので INF の検査は飛ばした" -ForegroundColor Yellow
    }

    Copy-Item (Join-Path $here "build\$($a.Dir)\sheepdog-sensor.sys") $pkg
    Copy-Item (Join-Path $here "build\$($a.Dir)\sheepdog-sensor.pdb") $pkg

    $cabName = "sheepdog-sensor-$version-$($a.Name).cab"
    $ddf = Join-Path $stage 'sheepdog-sensor.ddf'
    @"
; $cabName : the cab for attestation signing at Partner Center ($($a.Name) only)
.OPTION EXPLICIT
.Set CabinetNameTemplate=$cabName
.Set DiskDirectoryTemplate=.
.Set CompressionType=LZX
.Set CompressionMemory=21
.Set UniqueFiles=Yes
.Set Cabinet=on
.Set Compress=on
.Set MaxDiskSize=0
.Set RptFileName=nul
.Set InfFileName=nul
.Set DestinationDir=sheepdog-sensor
sheepdog-sensor\sheepdog-sensor.inf
sheepdog-sensor\sheepdog-sensor.sys
sheepdog-sensor\sheepdog-sensor.pdb
"@ | Set-Content -Path $ddf -Encoding ascii

    Push-Location $stage
    try {
        $r = & $makecab /F sheepdog-sensor.ddf 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { Write-Host $r; Fail "$($a.Name): makecab に失敗した" }
    } finally { Pop-Location }
    $cab = Join-Path $outDir $cabName
    Move-Item (Join-Path $stage $cabName) $cab -Force

    # Extract the finished cab again and check: all 3 files are under sheepdog-sensor\ and the contents are the same
    $verify = Join-Path $stage 'verify'
    New-Item -ItemType Directory -Force -Path $verify | Out-Null
    $r = & $expand $cab '-F:*' $verify 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Host $r; Fail "$($a.Name): cab を展開できない" }
    $inCab = @(Get-ChildItem $verify -Recurse -File)
    if ($inCab.Count -ne 3) { Fail "$($a.Name): cab のファイル数が 3 ではない ($($inCab.Count))" }
    foreach ($f in 'sheepdog-sensor.inf', 'sheepdog-sensor.sys', 'sheepdog-sensor.pdb') {
        $x = Join-Path $verify "sheepdog-sensor\$f"
        if (-not (Test-Path $x)) { Fail "$($a.Name): cab に sheepdog-sensor\$f が無い" }
        if ((Get-FileHash $x).Hash -ne (Get-FileHash (Join-Path $pkg $f)).Hash) { Fail "$($a.Name): cab の中の $f が元と違う" }
    }
    Remove-Item $verify -Recurse -Force
    $made += [pscustomobject]@{
        Arch = $a.Name; Cab = $cab; Bytes = (Get-Item $cab).Length
        SHA256 = (Get-FileHash $cab -Algorithm SHA256).Hash
        SysSHA256 = (Get-FileHash (Join-Path $pkg 'sheepdog-sensor.sys') -Algorithm SHA256).Hash
    }
    Ok "$cabName"
}

$made | Format-List Arch, Cab, Bytes, SHA256, SysSHA256
ConvertTo-Json -InputObject @($made) | Set-Content (Join-Path $outDir 'manifest.json') -Encoding utf8

Write-Host ''
Write-Host '次にすること (本人の作業):' -ForegroundColor Cyan
Write-Host '  1) EV 証明書のトークンを挿し、cab を 1 つずつ署名する:'
foreach ($m in $made) {
    Write-Host "       signtool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /a `"$($m.Cab)`""
}
Write-Host '     (タイムスタンプの URL は証明書の発行元のものに合わせる)'
if ($Arch -eq 'both') {
    Write-Host '  2) Partner Center で「新しいハードウェアの提出」を 2 回行う。x64 と ARM64 は別の Product にする。'
} else {
    Write-Host "  2) Partner Center で「新しいハードウェアの提出」を行う。今回は $Arch だけ。署名を求める対象も $Arch の Windows だけを選ぶ。"
}
