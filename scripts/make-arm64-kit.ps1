# Makes the kit to take to ARM64 Windows for the checks (used together with scripts\arm64-check.ps1).
#
#   .\scripts\make-arm64-kit.ps1                 makes dist\arm64-kit\ and dist\arm64-kit.zip
#   .\scripts\make-arm64-kit.ps1 -Arch amd64     the same kit for x64 (dist\amd64-kit). For a rehearsal of the check script
#   -NoBuild   use what is in build\ and driver\build\ now
#
# This script does not change the settings of the PC and does not load the driver. It writes only in build\, driver\build\ and dist\.
# The driver in pkg\ gets a test signature with a throwaway certificate made on the spot, and the certificate is deleted
# together with its key (the same way as make-vm-kit.ps1). The result is for checks only. Never distribute it.
[CmdletBinding()]
param(
    [ValidateSet('arm64', 'amd64')]
    [string]$Arch = 'arm64',
    [switch]$NoBuild
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$Root = Split-Path -Parent $PSScriptRoot
$Kit = Join-Path $Root "dist\$Arch-kit"
$Zip = Join-Path $Root "dist\$Arch-kit.zip"
$Sys = Join-Path $Root "driver\build\$Arch\sheepdog-sensor.sys"

function Say([string]$m) { Write-Host "== $m" -ForegroundColor Cyan }
function Fail([string]$m) { Write-Host "失敗: $m" -ForegroundColor Red; exit 1 }
function Invoke-Native([scriptblock]$block) { $ErrorActionPreference = 'Continue'; & $block 2>&1 | ForEach-Object { "$_" } }

if (-not $NoBuild) {
    Say 'ドライバとエージェントをビルドする (読み込まない)'
    & cmd.exe /c "`"$(Join-Path $Root 'driver\build-driver.bat')`""
    if ($LASTEXITCODE -ne 0) { Fail 'ドライバのビルドに失敗しました。' }
    & cmd.exe /c "`"$(Join-Path $Root 'build.bat')`""
    if ($LASTEXITCODE -ne 0) { Fail 'エージェントのビルドに失敗しました。' }
}
$agent = Join-Path $Root 'build\sheepdog.exe'
$rules = & (Join-Path $PSScriptRoot 'rules-all.ps1') -Plain
foreach ($f in $Sys, $agent, $rules) { if (-not (Test-Path -LiteralPath $f)) { Fail "ありません: $f" } }
$b = [IO.File]::ReadAllBytes($Sys); $pe = [BitConverter]::ToInt32($b, 0x3C); $machine = [BitConverter]::ToUInt16($b, $pe + 4)
$wantMachine = @{ arm64 = 0xAA64; amd64 = 0x8664 }[$Arch]
if ($machine -ne $wantMachine) { Fail ("ドライバの種類が違います: 0x{0:X4} ($Sys)" -f $machine) }
$sysVer = (Get-Item -LiteralPath $Sys).VersionInfo.FileVersion

if (Test-Path -LiteralPath $Kit) {
    if ((Split-Path -Leaf $Kit) -ne "$Arch-kit") { Fail "消す場所が想定と違います: $Kit" }
    Remove-Item -LiteralPath $Kit -Recurse -Force
}
$driver = Join-Path $Kit 'driver'; $pkg = Join-Path $Kit 'pkg'; $ag = Join-Path $Kit 'agent'
New-Item -ItemType Directory -Path $driver, $pkg, (Join-Path $ag 'rules') -Force | Out-Null

Copy-Item -LiteralPath $Sys -Destination $driver
Copy-Item -LiteralPath (Join-Path $Root 'driver\vm-isolation-test.ps1') -Destination $driver
Copy-Item -LiteralPath $agent -Destination $ag
Copy-Item -LiteralPath $rules -Destination (Join-Path $ag 'rules')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'arm64-check.ps1') -Destination $Kit

# ---- INF + catalog (test signature) --------------------------------------
Say 'INF とカタログの組を作る (テスト用の署名)'
Copy-Item -LiteralPath $Sys -Destination $pkg
Copy-Item -LiteralPath (Join-Path $Root 'driver\sheepdog-sensor.inf') -Destination $pkg
$inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x86\Inf2Cat.exe' -ErrorAction SilentlyContinue |
           Sort-Object FullName | Select-Object -Last 1
if (-not $inf2cat) { Fail 'Inf2Cat.exe がありません (Windows Driver Kit を入れる)。' }
$osList = if ($Arch -eq 'arm64') { '10_NI_ARM64', '10_CO_ARM64', '10_VB_ARM64', '10_RS3_ARM64' } else { , '10_X64' }
$catOk = $false; $usedOs = ''
foreach ($osv in $osList) {
    $out = @(Invoke-Native { & $inf2cat.FullName "/driver:$pkg" "/os:$osv" /uselocaltime })
    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $pkg 'sheepdog-sensor.cat'))) { $catOk = $true; $usedOs = $osv; break }
}
if (-not $catOk) { $out | ForEach-Object { Write-Host "  $_" }; Fail 'カタログを作れませんでした (Inf2Cat)。' }

$certSubject = 'CN=sheepdog VM test (trust only inside a test VM)'
$signProblem = ''
foreach ($st in 'My', 'CA') {
    Get-ChildItem "Cert:\CurrentUser\$st" | Where-Object { $_.Subject -eq $certSubject } | ForEach-Object {
        if ($st -eq 'My') { Remove-Item -LiteralPath $_.PSPath -DeleteKey -Force -ErrorAction SilentlyContinue }
        else { Remove-Item -LiteralPath $_.PSPath -Force -ErrorAction SilentlyContinue }
    }
}
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $certSubject -CertStoreLocation Cert:\CurrentUser\My `
            -KeyUsage DigitalSignature -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(60)
try {
    foreach ($n in 'sheepdog-sensor.sys', 'sheepdog-sensor.cat') {
        $r = Set-AuthenticodeSignature -LiteralPath (Join-Path $pkg $n) -Certificate $cert -HashAlgorithm SHA256
        if (-not $r.SignerCertificate -or $r.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { $signProblem = "$n に署名を付けられませんでした ($($r.StatusMessage))" }
    }
    Export-Certificate -Cert $cert -FilePath (Join-Path $pkg 'sheepdog-vm-test.cer') | Out-Null
} finally {
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force -ErrorAction SilentlyContinue
    foreach ($st in 'CA', 'Root', 'TrustedPublisher') {
        Get-ChildItem "Cert:\CurrentUser\$st" | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
if ($signProblem) { Fail $signProblem }
$left = @(Get-ChildItem Cert:\CurrentUser -Recurse | Where-Object { $_.PSObject.Properties['Thumbprint'] -and $_.Thumbprint -eq $cert.Thumbprint })
if ($left.Count) { Fail "使い捨ての証明書が、この PC に残っています (拇印 $($cert.Thumbprint))。証明書の管理 (certmgr.msc) で消してください。" }

# ---- .cmd files to start it ("Run as administrator") ---------------------
$cmds = @{
    '1-prepare.cmd'      = 'Prepare'
    '2-run.cmd'          = 'Run'
    '3-verifier-on.cmd'  = 'VerifierOn'
    '4-verifier-off.cmd' = 'VerifierOff'
}
foreach ($k in $cmds.Keys) {
    $body = "@echo off`r`ncd /d `"%~dp0`"`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0arm64-check.ps1`" -Stage $($cmds[$k])`r`necho.`r`npause`r`n"
    [IO.File]::WriteAllText((Join-Path $Kit $k), $body, [Text.Encoding]::ASCII)
}

if (Test-Path -LiteralPath $Zip) { Remove-Item -LiteralPath $Zip -Force }
Compress-Archive -Path (Join-Path $Kit '*') -DestinationPath $Zip
$hash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLower()
Say 'できたもの'
Get-ChildItem -LiteralPath $Kit -Recurse -File | ForEach-Object { '{0,10:N0}  {1}' -f $_.Length, $_.FullName.Substring($Kit.Length + 1) }
Write-Host ''
Write-Host "  zip      : $Zip ($('{0:N0}' -f (Get-Item -LiteralPath $Zip).Length) バイト)"
Write-Host "  SHA-256  : $hash"
Write-Host "  ドライバ : $sysVer ($Arch)。カタログは $usedOs 向け、テスト用の署名 (拇印 $($cert.Thumbprint)。鍵はこの PC から消した)"
Write-Host '確認用の一式です。配布しない。' -ForegroundColor Yellow
