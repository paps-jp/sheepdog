# Makes one exe (sheepdog-setup.exe) from the folder of the release package.
#
#   .\scripts\make-setup-exe.ps1 -PackageDir dist\sheepdog-1.0.0 -Out dist\sheepdog-setup-1.0.0-unsigned.exe
#
# Only what the installation needs goes in: sheepdog.exe, sheepdogw.exe, sheepdog-gate-1.dll and its -x86, rules\sheepdog.rules,
# the 3 files in driver\, and server.txt (if there is one). setup.cmd, 導入手順.txt (the installation steps) and SHA256SUMS do not go in
# (a single exe does not need them). If enroll.txt (the registration code of one person) has got in, it stops.
#
# The exe it makes is not signed. Even if the exe files inside are signed, the outside needs its own signature
# (sign-release.ps1 -Setup). Usually make-release.ps1 calls this.
#
# After making the exe, it has the exe extract its contents (--extract-to; installs nothing) and checks that
# they do not differ from the original files by a single byte. This script does not change the settings of the PC.
# Works in both Windows PowerShell 5.1 and PowerShell 7.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PackageDir,
    [Parameter(Mandatory = $true)][string]$Out
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
function Fail($text) { Write-Host "`n失敗: $text" -ForegroundColor Red; exit 1 }
function Get-Sha256($path) { return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }

$PackageDir = (Resolve-Path -LiteralPath $PackageDir).Path
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)

# The order is fixed too (the same input gives the same contents)
$need = 'sheepdog.exe', 'sheepdogw.exe', 'sheepdog-gate-1.dll', 'sheepdog-gate-1-x86.dll', 'rules/sheepdog.rules'
$maybe = 'driver/sheepdog-sensor.inf', 'driver/sheepdog-sensor.cat', 'driver/sheepdog-sensor.sys', 'server.txt'
$files = @()
foreach ($rel in $need) {
    if (-not (Test-Path -LiteralPath (Join-Path $PackageDir $rel) -PathType Leaf)) { Fail "配布物のフォルダに $rel がありません: $PackageDir" }
    $files += $rel
}
foreach ($rel in $maybe) {
    if (Test-Path -LiteralPath (Join-Path $PackageDir $rel) -PathType Leaf) { $files += $rel }
}
$drv = @($files | Where-Object { $_ -like 'driver/*' })
if ($drv.Count -ne 0 -and $drv.Count -ne 3) { Fail "driver\ のファイルが 3 つ揃っていません ($($drv -join ', '))。" }
if (Get-ChildItem -LiteralPath $PackageDir -Recurse -File -Filter 'enroll.txt') {
    Fail 'enroll.txt (人ごとの登録コード) が配布物のフォルダにあります。全員に配る exe に入れてはいけません。'
}

# ---- Pack the contents: "SDPK1\0\0\0" count(u32) { name length(u16) name size(u32) contents } ... (src\setupstub.c) ----
$work = Join-Path $Root 'build\setup'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$payload = Join-Path $work ("payload-{0}.bin" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
$ms = New-Object IO.MemoryStream
$bw = New-Object IO.BinaryWriter($ms)
try {
    $bw.Write([Text.Encoding]::ASCII.GetBytes('SDPK1'))
    $bw.Write([byte[]](0, 0, 0))
    $bw.Write([uint32]$files.Count)
    foreach ($rel in $files) {
        $name = [Text.Encoding]::ASCII.GetBytes($rel)
        $data = [IO.File]::ReadAllBytes((Join-Path $PackageDir $rel))
        $bw.Write([uint16]$name.Length)
        $bw.Write($name)
        $bw.Write([uint32]$data.Length)
        $bw.Write($data)
    }
    $bw.Flush()
    [IO.File]::WriteAllBytes($payload, $ms.ToArray())
} finally { $bw.Dispose(); $ms.Dispose() }

# ---- Build ----
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Force }
$old = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try { $log = @(& cmd.exe /c "`"$(Join-Path $PSScriptRoot 'build-setup.bat')`" `"$payload`" `"$Out`"" 2>&1 | ForEach-Object { "$_" }) }
finally { $ErrorActionPreference = $old }
$rc = $LASTEXITCODE
Remove-Item -LiteralPath $payload -Force -ErrorAction SilentlyContinue
if ($rc -ne 0 -or -not (Test-Path -LiteralPath $Out)) { Fail ("build-setup.bat が失敗しました (終了コード $rc)。`n" + ($log -join "`n")) }

# ---- Have the finished exe extract them, and compare with the originals ----
$check = Join-Path $work ("check-{0}" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
$p = Start-Process -FilePath $Out -ArgumentList '--extract-to', "`"$check`"" -Wait -PassThru -WindowStyle Hidden
try {
    if ($p.ExitCode -ne 0) { Fail "できた exe が中身を取り出せませんでした (終了コード $($p.ExitCode))。" }
    $got = @(Get-ChildItem -LiteralPath $check -Recurse -File | ForEach-Object { $_.FullName.Substring($check.Length + 1).Replace('\', '/') } | Sort-Object)
    $diff = Compare-Object ($files | Sort-Object) $got
    if ($diff) { Fail ("取り出した中身が想定と違います: " + (($diff | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ', ')) }
    foreach ($rel in $files) {
        if ((Get-Sha256 (Join-Path $PackageDir $rel)) -ne (Get-Sha256 (Join-Path $check $rel))) { Fail "取り出した $rel が元と違います。" }
    }
} finally {
    if (Test-Path -LiteralPath $check) { Remove-Item -LiteralPath $check -Recurse -Force }
}

$vi = (Get-Item -LiteralPath $Out).VersionInfo
[pscustomobject]@{
    Path    = $Out
    Bytes   = (Get-Item -LiteralPath $Out).Length
    SHA256  = Get-Sha256 $Out
    Version = $vi.ProductVersion
    Files   = $files
}
