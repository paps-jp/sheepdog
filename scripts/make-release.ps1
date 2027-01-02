# Makes the release package.
#
#   Build -> collect in dist\sheepdog-<version>\ the 2 exe files, rules, driver (3 signed files),
#   server.txt (when -Server is given), setup.cmd, 導入手順.txt (the installation steps) and SHA256SUMS
#   -> make a zip.
#
#   The address of the management server is not built into the exe. It is written in server.txt (line 1) of the package.
#   The same signed exe can be used as is for every organization (only server.txt differs between organizations).
#
#   .\scripts\make-release.ps1 -Server https://console.example.org
#       For checks before signing. If an exe is not signed, it shows a prominent warning and adds -unsigned to the name
#       (dist\sheepdog-<version>-unsigned\ and .zip). Never distribute it.
#
#   .\scripts\make-release.ps1 -Server https://console.example.org -RequireSigned
#       For distribution. Fails unless both exe files have a valid signature (PAPS, N.P.O., with a timestamp).
#       It does not build (building again would give an exe without a signature).
#
# Order:  make-release.ps1 (for checks) -> sign-release.ps1 -SkipSys -> make-release.ps1 -RequireSigned
#         -> sign-release.ps1 -Setup
#
# Together with the zip, it also makes one exe with the same contents (dist\sheepdog-setup-<version>-unsigned.exe)
# (make-setup-exe.ps1). A double-click is enough to install it, and it is also what the link in the instructions ("案内") from the admin console gives out.
# The outer exe is signed separately, so it is always -unsigned when it is made. sign-release.ps1 -Setup signs it and
# makes dist\sheepdog-setup-<version>.exe (only when the exe files inside are signed).
#
# This script does not change the settings of the PC (it writes only in build\ and dist\).
# Works in both Windows PowerShell 5.1 and PowerShell 7.

[CmdletBinding()]
param(
    # The address of the management server. It goes into server.txt of the package, and setup reads it. Without it,
    # server.txt is not made, so the registration screen shows the server address field ("サーバのアドレス") and
    # the user has to fill it in.
    [string]$Server,

    # The folder with the driver files signed by Microsoft (.inf / .cat / .sys).
    # Without it, <repository>\driver\package\signed\drivers\sheepdog-sensor is used
    # (when run from a git worktree, the same place in the main repository is looked at).
    [string]$DriverDir,

    [string]$OutDir,

    # Do not build; use the exe files in build\ now.
    [switch]$NoBuild,

    # For distribution: fail if an exe has no valid signature (includes -NoBuild).
    [switch]$RequireSigned
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 started from PowerShell 7 inherits PSModulePath with the entries of 7,
# and sometimes cannot load standard commands (Get-FileHash, Get-AuthenticodeSignature).
# When running in 5.1, take out the module folders of 7.
if ($PSVersionTable.PSVersion.Major -lt 6 -and $env:PSModulePath) {
    $own = Join-Path $PSHOME 'Modules'
    $keep = @($env:PSModulePath -split ';' | Where-Object { $_ -and $_ -notmatch '\\PowerShell\\' })
    if ($keep -notcontains $own) { $keep += $own }
    $env:PSModulePath = $keep -join ';'
}
Set-StrictMode -Version 2

$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist' }
if ($RequireSigned) { $NoBuild = $true }

$ExpectedExeSigner = 'PAPS, N.P.O.'
$ExpectedCatSigner = 'Microsoft Windows Hardware Compatibility Publisher'
# Driver versions that are not to be delivered any more (DriverVer in the INF). They can be packed, but a prominent
# warning is shown. The version to deliver is 1.1.0.0 or newer.
$OldDriverVers = @('12/06/2026,1.0.0.0')
$script:Warnings = @()

function Say($text)  { Write-Host $text }
function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Warn($text) { $script:Warnings += $text; Write-Host "警告: $text" -ForegroundColor Yellow }
function Fail($text) { Write-Host "`n失敗: $text" -ForegroundColor Red; exit 1 }

# Runs an external command and returns its output (standard error too) as an array of lines. The exit code is in $LASTEXITCODE.
# With 'Stop', Windows PowerShell 5.1 throws when it receives standard error, so it is relaxed only during the call.
function Invoke-Native([string]$file, [string[]]$arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { return @(& $file @arguments 2>&1 | ForEach-Object { "$_" }) }
    finally { $ErrorActionPreference = $old }
}

function Get-PeMachine($path) {
    $b = [IO.File]::ReadAllBytes($path)
    $pe = [BitConverter]::ToInt32($b, 0x3c)
    return [BitConverter]::ToUInt16($b, $pe + 4)
}

function Get-Sha256($path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# ---------------------------------------------------------------- Version
Step '版を確かめる'
$header = Get-Content -LiteralPath (Join-Path $Root 'src\sheepdog.h') -Raw
if ($header -notmatch '#define\s+SD_VERSION\s+"([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)"') {
    Fail 'src\sheepdog.h に SD_VERSION "x.y.z" (または "x.y.z.w") が見つかりません。'
}
$Version = $Matches[1]

$rc = Get-Content -LiteralPath (Join-Path $Root 'src\sheepdog.rc') -Raw
$rcParts = foreach ($n in 'MAJOR', 'MINOR', 'PATCH') {
    if ($rc -notmatch "#define\s+SD_VER_$n\s+([0-9]+)") { Fail "src\sheepdog.rc に SD_VER_$n が見つかりません。" }
    $Matches[1]
}
$rcVersion = $rcParts -join '.'
# The fourth number (SD_VER_BUILD) is added to the version only when it is not 0 ("1.0.2.1")
if ($rc -match '#define\s+SD_VER_BUILD\s+([0-9]+)' -and [int]$Matches[1] -ne 0) { $rcVersion += '.' + [int]$Matches[1] }
if ($rcVersion -ne $Version) {
    Fail "版が合っていません: src\sheepdog.h は $Version、src\sheepdog.rc は $rcVersion。両方を同じにしてください。"
}
Say "版: $Version (sheepdog.h と sheepdog.rc が一致)"

# ---------------------------------------------------------------- Server
if ($Server) {
    # It is written into the package, so only let through characters that can be in an address
    if ($Server -notmatch '^https?://[A-Za-z0-9.\-]+(:[0-9]+)?(/[A-Za-z0-9._~/\-]*)?$') {
        Fail "サーバのアドレスの形が正しくありません: $Server (例: https://console.example.org)"
    }
    if ($Server -notmatch '^https://') {
        # setup does not register to a server that is not https (this PC itself and --allow-http are the exceptions)
        if ($RequireSigned) { Fail "配布用のサーバのアドレスは https:// で始まる必要があります: $Server" }
        if ($Server -match '^http://(127\.0\.0\.1|localhost)(:|/|$)') {
            Warn "サーバのアドレスがこの PC 自身です ($Server)。手元での確認にだけ使えます。"
        } else {
            Warn "サーバのアドレスが https ではありません ($Server)。setup は登録を断ります (終了コード 14。--allow-http を付けたときだけ通る)。"
        }
    }
} elseif ($RequireSigned) {
    Warn 'サーバのアドレス (-Server) がありません。登録の画面に「サーバのアドレス」の欄が出て、使う人が自分で入れることになります。'
}

# ---------------------------------------------------------------- Driver
Step 'ドライバ (Microsoft の署名つき) を確かめる'
if (-not $DriverDir) {
    $rel = 'driver\package\signed\drivers\sheepdog-sensor'
    $candidates = @((Join-Path $Root $rel))
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $common = @(Invoke-Native 'git' @('-C', $Root, 'rev-parse', '--path-format=absolute', '--git-common-dir'))
        if ($LASTEXITCODE -eq 0 -and $common.Count -eq 1) {
            $main = Split-Path -Parent ($common[0] -replace '/', '\')
            if ($main -ne $Root) { $candidates += (Join-Path $main $rel) }
        }
    }
    $DriverDir = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $DriverDir) {
        Fail ("署名済みのドライバが見つかりません。探した場所:`n  " + ($candidates -join "`n  ") + "`n-DriverDir で場所を指定してください。")
    }
}
$DriverDir = (Resolve-Path -LiteralPath $DriverDir).Path
Say "場所: $DriverDir"

$drv = @{}
foreach ($ext in 'inf', 'cat', 'sys') {
    $p = Join-Path $DriverDir "sheepdog-sensor.$ext"
    if (-not (Test-Path -LiteralPath $p)) { Fail "ありません: $p" }
    $drv[$ext] = $p
}

$catSig = Get-AuthenticodeSignature -LiteralPath $drv.cat
$sysSig = Get-AuthenticodeSignature -LiteralPath $drv.sys
Say ("  .cat  {0,-10} {1}" -f $catSig.Status, $(if ($catSig.SignerCertificate) { $catSig.SignerCertificate.Subject } else { '(署名なし)' }))
Say ("  .sys  {0,-10} {1}" -f $sysSig.Status, $(if ($sysSig.SignerCertificate) { $sysSig.SignerCertificate.Subject } else { '(署名なし)' }))
if ($catSig.Status -ne 'Valid') { Fail "ドライバの .cat の署名が Valid ではありません ($($catSig.Status))。" }
if ($sysSig.Status -ne 'Valid') { Fail "ドライバの .sys の署名が Valid ではありません ($($sysSig.Status))。" }
if ($catSig.SignerCertificate.Subject -notmatch [regex]::Escape($ExpectedCatSigner)) {
    Fail "ドライバの .cat が Microsoft ($ExpectedCatSigner) の署名ではありません。テスト署名のドライバは配布できません。"
}
if ((Get-PeMachine $drv.sys) -ne 0x8664) { Fail 'ドライバの .sys が x64 用ではありません。' }

# Are the .inf and .sys the same as the ones listed in this .cat (not rewritten after signing)
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
    Sort-Object { [version]$_.Directory.Parent.Name } | Select-Object -Last 1
if ($signtool) {
    foreach ($ext in 'inf', 'sys') {
        $out = @(Invoke-Native $signtool.FullName @('verify', '/pa', '/c', $drv.cat, $drv[$ext]))
        if ($LASTEXITCODE -ne 0) {
            Fail ("sheepdog-sensor.$ext が .cat に載っているものと違います (署名のあとで変わっています)。`n" + ($out -join "`n"))
        }
    }
    Say '  .inf と .sys は .cat に載っているものと同じです。'
} else {
    Warn 'signtool が無いので、.inf / .sys と .cat の突き合わせを飛ばしました (Windows SDK を入れると確かめられます)。'
}
$driverVer = ''
if ((Get-Content -LiteralPath $drv.inf -Raw) -match '(?m)^\s*DriverVer\s*=\s*(\S+)') { $driverVer = $Matches[1] }
Say "  DriverVer = $driverVer"
$oldDriver = ($OldDriverVers -contains $driverVer)
if ($oldDriver) {
    $bar = '!' * 68
    Write-Host ''
    Write-Host $bar -ForegroundColor Black -BackgroundColor Yellow
    Write-Host '!!  このドライバは古い版です。配らないでください。                  !!' -ForegroundColor Black -BackgroundColor Yellow
    Write-Host '!!  配るのは 1.1.0.0 か、それより新しい版です。                     !!' -ForegroundColor Black -BackgroundColor Yellow
    Write-Host $bar -ForegroundColor Black -BackgroundColor Yellow
    $script:Warnings += "ドライバ (DriverVer $driverVer) は古い版です。配らないでください (配るのは 1.1.0.0 か、それより新しい版)。"
}

# ---------------------------------------------------------------- Build
$exeNames = 'sheepdog.exe', 'sheepdogw.exe'
# What Windows loads into PowerShell (src\gate.c), for programs of 64 and of 32 bits: the same version, the same signature
$gates = @{ 'sheepdog-gate-1.dll' = 0x8664; 'sheepdog-gate-1-x86.dll' = 0x14c }
$binNames = $exeNames + @($gates.Keys | Sort-Object)
$buildDir = Join-Path $Root 'build'
if ($NoBuild) {
    Step 'ビルドは飛ばす (いまの build\ の exe を使う)'
} else {
    Step 'ビルドする'
    $started = Get-Date
    & cmd.exe /c (Join-Path $Root 'build.bat')
    if ($LASTEXITCODE -ne 0) { Fail "build.bat が失敗しました (終了コード $LASTEXITCODE)。" }
    foreach ($n in $binNames) {
        $p = Join-Path $buildDir $n
        if (-not (Test-Path -LiteralPath $p)) { Fail "ビルドしたのに $p がありません。" }
        if ((Get-Item -LiteralPath $p).LastWriteTime -lt $started.AddSeconds(-2)) { Fail "$p が新しくなっていません。" }
    }
}

Step 'exe を確かめる'
$exe = @{}
foreach ($n in $binNames) {
    $p = Join-Path $buildDir $n
    if (-not (Test-Path -LiteralPath $p)) { Fail "ありません: $p (先にビルドしてください)" }
    $want = if ($gates.ContainsKey($n)) { $gates[$n] } else { 0x8664 }
    if ((Get-PeMachine $p) -ne $want) { Fail "$n の種類 (64 / 32 ビット) が違います。" }
    $vi = (Get-Item -LiteralPath $p).VersionInfo
    if ($vi.ProductVersion -ne $Version) {
        Fail "$n の版情報が $($vi.ProductVersion) で、SD_VERSION の $Version と合いません。ビルドし直してください。"
    }
    # The version information comes from sheepdog.rc. Also check SD_VERSION, which is built into the code
    # (so that -NoBuild does not pack an exe from before SD_VERSION was changed). The exe is not run;
    # the string it gives the server as its name, L"sheepdog/<version>" (http.c), is searched for inside it.
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $needle = $latin1.GetString([Text.Encoding]::Unicode.GetBytes("sheepdog/$Version" + [char]0))
    if (-not $gates.ContainsKey($n) -and $latin1.GetString([IO.File]::ReadAllBytes($p)).IndexOf($needle, [StringComparison]::Ordinal) -lt 0) {
        Fail "$n の中の版が SD_VERSION の $Version と合いません (古いビルドです)。ビルドし直してください。"
    }
    if ($vi.OriginalFilename -ne $n) { Fail "$n の版情報の元のファイル名が $($vi.OriginalFilename) になっています。" }
    if ($vi.CompanyName -ne $ExpectedExeSigner) { Fail "$n の版情報の会社名が $($vi.CompanyName) になっています。" }
    $exe[$n] = Get-AuthenticodeSignature -LiteralPath $p
    Say ("  {0,-24} 版 {1}  署名 {2}" -f $n, $vi.ProductVersion, $exe[$n].Status)
}

# If a source file is newer than the exe, an old exe is about to be packed
$exeTime = ($binNames | ForEach-Object { (Get-Item -LiteralPath (Join-Path $buildDir $_)).LastWriteTime } | Sort-Object | Select-Object -First 1)
$newer = Get-ChildItem -LiteralPath (Join-Path $Root 'src') -File | Where-Object { $_.LastWriteTime -gt $exeTime }
if ($newer) {
    Warn ("exe より新しいソースがあります (" + (($newer | Select-Object -First 5 | ForEach-Object Name) -join ', ') + ")。古い exe を詰めていないか確かめてください。")
}

$states = @($binNames | ForEach-Object { $exe[$_].Status.ToString() } | Sort-Object -Unique)
$signed = $false
if ($states.Count -eq 1 -and $states[0] -eq 'NotSigned') {
    $signed = $false
} else {
    foreach ($n in $binNames) {
        $s = $exe[$n]
        if ($s.Status -eq 'NotSigned') { Fail "$n だけ署名がありません。4 本とも署名してください (sign-release.ps1 -SkipSys)。" }
        if ($s.Status -ne 'Valid') { Fail "$n の署名が Valid ではありません ($($s.Status): $($s.StatusMessage))。" }
        if ($s.SignerCertificate.Subject -notmatch [regex]::Escape($ExpectedExeSigner)) {
            Fail "$n が $ExpectedExeSigner 以外の証明書で署名されています: $($s.SignerCertificate.Subject)"
        }
        if (-not $s.TimeStamperCertificate) { Fail "$n の署名にタイムスタンプがありません (証明書の期限が切れると無効になります)。" }
    }
    $signed = $true
    Say "  exe と DLL の 4 本とも有効な署名です: $($exe[$exeNames[0]].SignerCertificate.Subject)"
}

if (-not $signed) {
    $bar = '!' * 68
    Write-Host ''
    Write-Host $bar -ForegroundColor Black -BackgroundColor Yellow
    Write-Host '!!  exe に署名がありません。これは「署名前の確認用」です。          !!' -ForegroundColor Black -BackgroundColor Yellow
    Write-Host '!!  このまま配ってはいけません (入れるときに警告が出ます)。         !!' -ForegroundColor Black -BackgroundColor Yellow
    Write-Host '!!  配布用: sign-release.ps1 -SkipSys → make-release.ps1 -RequireSigned !!' -ForegroundColor Black -BackgroundColor Yellow
    Write-Host $bar -ForegroundColor Black -BackgroundColor Yellow
    if ($RequireSigned) { Fail '-RequireSigned ですが、exe に署名がありません。配布物は作っていません。' }
    $script:Warnings += 'exe に署名がありません (署名前の確認用)。'
}

# ---------------------------------------------------------------- Collect
$name = "sheepdog-$Version"
if (-not $signed) { $name += '-unsigned' }
$pkg = Join-Path $OutDir $name
$zip = "$pkg.zip"

Step "集める: $pkg"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# Delete only what was made before under the same name (the folder and zip that this script makes in dist)
# The single exe: the unsigned one, its memo, and the one signed before (the contents change, so do not leave an old signed one)
$setupUnsigned = Join-Path $OutDir "sheepdog-setup-$Version-unsigned.exe"
$setupSigned = Join-Path $OutDir "sheepdog-setup-$Version.exe"
foreach ($old in $pkg, $zip, "$zip.sha256", $setupUnsigned, "$setupUnsigned.json", $setupSigned, "$setupSigned.sha256") {
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
}
New-Item -ItemType Directory -Path $pkg, (Join-Path $pkg 'rules'), (Join-Path $pkg 'driver') | Out-Null

foreach ($n in $binNames) { Copy-Item -LiteralPath (Join-Path $buildDir $n) -Destination $pkg }
# Anybody may have the installer: only the definitions that are in the repository go in. A registered PC
# fetches the others (server\app\rollout.py)
$plainRules = & (Join-Path $PSScriptRoot 'rules-all.ps1') -Plain
if (Select-String -LiteralPath $plainRules -Pattern '^\s*private\s*=' -Quiet) { throw "$plainRules holds a definition that is only for registered PCs" }
Copy-Item -LiteralPath $plainRules -Destination (Join-Path $pkg 'rules')
foreach ($ext in 'inf', 'cat', 'sys') { Copy-Item -LiteralPath $drv[$ext] -Destination (Join-Path $pkg 'driver') }

$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$utf8 = New-Object System.Text.UTF8Encoding($false)

# server.txt: setup reads line 1 as the address of the management server (sd_package_server in install.c)
if ($Server) { [IO.File]::WriteAllText((Join-Path $pkg 'server.txt'), "$Server`r`n", $utf8) }

# setup.cmd: sheepdogw.exe without arguments becomes the tray icon, so open it with setup.
# The contents are the same in every package (the server address is read from server.txt).
$cmdLines = @(
    '@echo off',
    'setlocal',
    'if exist "%~dp0sheepdogw.exe" goto run',
    'chcp 65001 >nul',
    'echo.',
    'echo  sheepdogw.exe が見つかりません。',
    'echo  zip を「すべて展開」してから、展開したフォルダの中の setup を開いてください。',
    'echo.',
    'pause',
    'exit /b 1',
    ':run',
    'start "" "%~dp0sheepdogw.exe" setup'
)
[IO.File]::WriteAllText((Join-Path $pkg 'setup.cmd'), (($cmdLines -join "`r`n") + "`r`n"), $utf8)

# 導入手順.txt (the installation steps; with a BOM so that Notepad does not garble it, and CRLF line ends)
$readme = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'release-readme.ja.txt'), $utf8)
$serverStep = ''
$quietServer = ''
$serverFile = ''
if ($Server) {
    $serverFile = "  server.txt         記録の送り先 (管理サーバのアドレス)`n"
} else {
    $serverStep = "   「サーバのアドレス」の欄があるときは、担当者から聞いたアドレスを入れます。`n"
    $quietServer = '--server <管理サーバのアドレス> '
}
$unsignedNote = ''
if (-not $signed) { $unsignedNote = "`n【署名前の確認用です。配布しないでください】`n" }
$readme = $readme.Replace('{VERSION}', $Version).Replace('{QUIET_SERVER}', $quietServer).
    Replace('{SERVER_FILE}', $serverFile).
    Replace('{SERVER_STEP}', $serverStep).Replace('{UNSIGNED_NOTE}', $unsignedNote)
if ($readme -match '\{[A-Z_]+\}') { Fail "導入手順のひな形に、置き換えていない印が残っています: $($Matches[0])" }
$readme = ($readme -replace "`r`n", "`n") -replace "`n", "`r`n"
[IO.File]::WriteAllText((Join-Path $pkg '導入手順.txt'), $readme, $utf8Bom)

# SHA256SUMS: in the form that sha256sum -c can check (hash, 2 spaces, relative path with / separators)
$files = Get-ChildItem -LiteralPath $pkg -Recurse -File | Sort-Object FullName
$sums = foreach ($f in $files) {
    $relPath = $f.FullName.Substring($pkg.Length + 1).Replace('\', '/')
    '{0}  {1}' -f (Get-Sha256 $f.FullName), $relPath
}
[IO.File]::WriteAllText((Join-Path $pkg 'SHA256SUMS'), (($sums -join "`n") + "`n"), $utf8)

# Check that what was collected is the same as the originals, and that the places are what install.c expects
$expect = 'SHA256SUMS', 'setup.cmd', 'sheepdog.exe', 'sheepdogw.exe', 'sheepdog-gate-1.dll', 'sheepdog-gate-1-x86.dll', '導入手順.txt',
          'driver/sheepdog-sensor.cat', 'driver/sheepdog-sensor.inf', 'driver/sheepdog-sensor.sys',
          'rules/sheepdog.rules'
if ($Server) { $expect += 'server.txt' }
$have = Get-ChildItem -LiteralPath $pkg -Recurse -File | ForEach-Object { $_.FullName.Substring($pkg.Length + 1).Replace('\', '/') }
$diff = Compare-Object ($expect | Sort-Object) ($have | Sort-Object)
if ($diff) { Fail ("配布物の中身が想定と違います: " + (($diff | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ', ')) }
foreach ($ext in 'inf', 'cat', 'sys') {
    if ((Get-Sha256 $drv[$ext]) -ne (Get-Sha256 (Join-Path $pkg "driver\sheepdog-sensor.$ext"))) { Fail "driver\sheepdog-sensor.$ext が元と違います。" }
}
foreach ($n in $binNames) {
    $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $pkg $n)
    if ($s.Status -ne $exe[$n].Status) { Fail "コピーした $n の署名の状態が変わりました ($($s.Status))。" }
}
if ($Server) {
    $back = "$(@([IO.File]::ReadAllLines((Join-Path $pkg 'server.txt'), $utf8)) | Select-Object -First 1)"
    if ($back -ne $Server) { Fail "server.txt の 1 行目が $Server になっていません: [$back]" }
}

# ---------------------------------------------------------------- zip
Step "zip にする: $zip"
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
# Add the files one by one: CreateFromDirectory of Windows PowerShell 5.1 writes \ as the separator in names,
# which makes a zip that cannot be opened outside Windows.
$zs = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
try {
    $zw = New-Object IO.Compression.ZipArchive($zs, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($f in (Get-ChildItem -LiteralPath $pkg -Recurse -File | Sort-Object FullName)) {
            $entryName = "$name/" + $f.FullName.Substring($pkg.Length + 1).Replace('\', '/')
            $entry = $zw.CreateEntry($entryName, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $f.LastWriteTime
            $dst = $entry.Open()
            $src = [IO.File]::OpenRead($f.FullName)
            try { $src.CopyTo($dst) } finally { $src.Dispose(); $dst.Dispose() }
        }
    } finally { $zw.Dispose() }
} finally { $zs.Dispose() }

# Open it again and check that the contents are the same
$za = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $inZip = @{}
    foreach ($e in $za.Entries) {
        if ($e.FullName.EndsWith('/')) { continue }
        $sha = [Security.Cryptography.SHA256]::Create()
        $st = $e.Open()
        try { $inZip[$e.FullName] = ([BitConverter]::ToString($sha.ComputeHash($st)) -replace '-', '').ToLowerInvariant() }
        finally { $st.Dispose(); $sha.Dispose() }
    }
} finally { $za.Dispose() }
foreach ($f in (Get-ChildItem -LiteralPath $pkg -Recurse -File)) {
    $entry = "$name/" + $f.FullName.Substring($pkg.Length + 1).Replace('\', '/')
    if (-not $inZip.ContainsKey($entry)) { Fail "zip に入っていません: $entry" }
    if ($inZip[$entry] -ne (Get-Sha256 $f.FullName)) { Fail "zip の中身が違います: $entry" }
}
if ($inZip.Count -ne $expect.Count) { Fail "zip のファイルの数が違います ($($inZip.Count) 個)。" }

$zipHash = Get-Sha256 $zip
[IO.File]::WriteAllText("$zip.sha256", ("{0}  {1}`n" -f $zipHash, (Split-Path -Leaf $zip)), $utf8)

# ---------------------------------------------------------------- The single exe
Step "1 つの exe にする: $setupUnsigned"
$made = & (Join-Path $PSScriptRoot 'make-setup-exe.ps1') -PackageDir $pkg -Out $setupUnsigned
if (-not $made -or -not (Test-Path -LiteralPath $setupUnsigned)) { Fail '1 つの exe を作れませんでした (上の出力を見てください)。' }
$made = @($made)[-1]
if ($made.Version -ne $Version) { Fail "1 つの exe の版情報が $($made.Version) で、$Version と合いません。" }
# Memo: sign-release.ps1 -Setup uses it to check that the file may be signed (are the exe files inside signed, has it not changed since it was made),
# and after signing compares the extracted contents with these hashes
$meta = [ordered]@{
    version       = $Version
    payloadSigned = [bool]$signed
    sha256        = $made.SHA256
    server        = "$Server"
    driverVer     = $driverVer
    files         = [ordered]@{}
}
foreach ($relPath in $made.Files) { $meta.files[$relPath] = Get-Sha256 (Join-Path $pkg $relPath.Replace('/', '\')) }
[IO.File]::WriteAllText("$setupUnsigned.json", (($meta | ConvertTo-Json -Depth 4) + "`n"), $utf8)

# ---------------------------------------------------------------- Summary
Step 'できたもの'
Get-ChildItem -LiteralPath $pkg -Recurse -File | ForEach-Object {
    Say ('  {0,9:N0}  {1}' -f $_.Length, $_.FullName.Substring($pkg.Length + 1))
}
Say ''
Say "  フォルダ : $pkg"
Say ("  zip      : {0} ({1:N0} バイト)" -f $zip, (Get-Item -LiteralPath $zip).Length)
Say "  SHA-256  : $zipHash"
Say "  サーバ   : $(if ($Server) { "$Server (server.txt)" } else { '(なし。登録の画面で入れる)' })"
Say "  ドライバ : DriverVer $driverVer、Microsoft の署名 Valid$(if ($oldDriver) { ' (古い版。配らない)' })"
Say "  exe      : $(if ($signed) { '署名あり (配布用)' } else { '署名なし (確認用。配布しない)' })"
Say ("  1 つの exe: {0} ({1:N0} バイト)。外側の署名はまだ" -f $setupUnsigned, $made.Bytes)

if ($script:Warnings.Count) {
    Write-Host "`n警告 ($($script:Warnings.Count) 件):" -ForegroundColor Yellow
    $script:Warnings | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
}
if ($signed) {
    Write-Host "`n配布用の zip ができました。配る前に、仮想マシンで導入と取り外しを確かめてください (scripts\verify-install.ps1)。" -ForegroundColor Green
    Write-Host "1 つの exe は、外側の署名がまだです。次: .\scripts\sign-release.ps1 -Setup  (dist\sheepdog-setup-$Version.exe ができる)" -ForegroundColor Green
} else {
    Write-Host "`n確認用の zip ができました (配布しない)。次は通し検証: scripts\verify-install.ps1" -ForegroundColor Yellow
}
exit 0
