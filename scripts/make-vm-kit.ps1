# Makes the kit to take to a virtual machine for the checks (docs\vm-test-guide.ja.md).
#
#   .\scripts\make-vm-kit.ps1            builds the driver and the agent, and makes dist\vm-kit\ and dist\vm-kit.zip
#   .\scripts\make-vm-kit.ps1 -NoBuild   uses what is in build\ and driver\build\ now
#
# This script does not change the settings of the PC and does not load the driver. It writes only in build\, driver\build\ and dist\.
# The driver for the third round (3-together\) gets a test signature with a throwaway certificate made on the spot.
# After signing, the certificate is deleted together with its key. It is not put in the trust settings of this PC (the root or "Trusted Publishers").
# The result is for checks only (the exe files are unsigned; driver 1.1.0.0 is unsigned or has a test signature). Never distribute it.
# Works in both Windows PowerShell 5.1 and PowerShell 7.

[CmdletBinding()]
param(
    [switch]$NoBuild
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$Root = Split-Path -Parent $PSScriptRoot
$Kit = Join-Path $Root 'dist\vm-kit'
$Zip = Join-Path $Root 'dist\vm-kit.zip'
$Agent = Join-Path $Kit '1-agent'
$Driver = Join-Path $Kit '2-driver'
$Together = Join-Path $Kit '3-together'
$Sys = Join-Path $Root 'driver\build\amd64\sheepdog-sensor.sys'

function Say([string]$m) { Write-Host "== $m" -ForegroundColor Cyan }
function Fail([string]$m) { Write-Host "失敗: $m" -ForegroundColor Red; exit 1 }
# Under 'Stop', Windows PowerShell 5.1 throws when an external command writes to standard error. Use 'Continue' only here
function Invoke-Native([scriptblock]$block) {
    $ErrorActionPreference = 'Continue'
    & $block 2>&1 | ForEach-Object { "$_" }
}

# ---- Driver (build only) -------------------------------------------------
if (-not $NoBuild) {
    Say 'ドライバをビルドする (読み込まない)'
    & cmd.exe /c "`"$(Join-Path $Root 'driver\build-driver.bat')`""
    if ($LASTEXITCODE -ne 0) { Fail 'ドライバのビルドに失敗しました。' }
}
if (-not (Test-Path -LiteralPath $Sys)) { Fail "ドライバがありません: $Sys (-NoBuild を外してやり直す)" }
$sysVer = (Get-Item -LiteralPath $Sys).VersionInfo.FileVersion

# ---- Make the output folder again ----------------------------------------
if (Test-Path -LiteralPath $Kit) {
    if ((Split-Path -Leaf $Kit) -ne 'vm-kit') { Fail "消す場所が想定と違います: $Kit" }
    Remove-Item -LiteralPath $Kit -Recurse -Force
}
New-Item -ItemType Directory -Path $Agent, $Driver -Force | Out-Null

# ---- Release package of the agent (no signature, no server address) ------
Say 'エージェントの配布物を作る'
$mr = @{ OutDir = $Agent }
if ($NoBuild) { $mr.NoBuild = $true }
& (Join-Path $PSScriptRoot 'make-release.ps1') @mr
if ($LASTEXITCODE -ne 0) { Fail '配布物を作れませんでした。' }
# The whole kit is zipped, so a zip of the package alone is not needed
Get-ChildItem -LiteralPath $Agent -File | Where-Object { $_.Name -like 'sheepdog-*.zip*' } | Remove-Item -Force
$pkg = @(Get-ChildItem -LiteralPath $Agent -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'sheepdogw.exe') })
if ($pkg.Count -ne 1) { Fail "配布物のフォルダが 1 つではありません ($($pkg.Count))。" }

Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vm-setup.cmd') -Destination (Join-Path $Agent 'setup-vm.cmd')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vm-isolate-test.ps1') -Destination $Agent
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vm-isolate-ipv6-test.ps1') -Destination $Agent

# ---- Driver --------------------------------------------------------------
Copy-Item -LiteralPath $Sys -Destination $Driver
Copy-Item -LiteralPath (Join-Path $Root 'driver\vm-isolation-test.ps1') -Destination $Driver

# ---- Third round: a package with the agent and the new driver together ----
# So that the new driver can be installed the same way as on the PC of a user organization (setup installs it with pnputil),
# replace the driver in the package with 1.1.0.0, make a catalog, and add a test signature.
Say 'エージェントと新しいドライバを組にした配布物を作る (ドライバはテスト用の署名)'
$inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x86\Inf2Cat.exe' -ErrorAction SilentlyContinue |
           Sort-Object FullName | Select-Object -Last 1
if (-not $inf2cat) { Fail 'Inf2Cat.exe がありません (Windows Driver Kit を入れる)。' }
New-Item -ItemType Directory -Path $Together -Force | Out-Null
$pkg3 = Join-Path $Together $pkg[0].Name
Copy-Item -LiteralPath $pkg[0].FullName -Destination $pkg3 -Recurse
$drv3 = Join-Path $pkg3 'driver'
Remove-Item -LiteralPath (Join-Path $drv3 'sheepdog-sensor.cat') -Force
Copy-Item -LiteralPath $Sys -Destination $drv3 -Force
Copy-Item -LiteralPath (Join-Path $Root 'driver\sheepdog-sensor.inf') -Destination $drv3 -Force
# Make the catalog (only makes a file)
$out = @(Invoke-Native { & $inf2cat.FullName "/driver:$drv3" /os:10_X64 /uselocaltime })
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $drv3 'sheepdog-sensor.cat'))) {
    $out | ForEach-Object { Write-Host "  $_" }
    Fail 'カタログを作れませんでした (Inf2Cat)。'
}
# Sign with a throwaway certificate. After signing, delete it together with its key
$certSubject = 'CN=sheepdog VM test (trust only inside a test VM)'
$signProblem = ''
# If an earlier run was stopped halfway and left one behind, delete it first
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
        # This PC does not trust the certificate, so the status does not become Valid. Only check that there is a signer
        $r = Set-AuthenticodeSignature -LiteralPath (Join-Path $drv3 $n) -Certificate $cert -HashAlgorithm SHA256
        if (-not $r.SignerCertificate -or $r.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { $signProblem = "$n に署名を付けられませんでした ($($r.StatusMessage))" }
    }
    Export-Certificate -Cert $cert -FilePath (Join-Path $Together 'sheepdog-vm-test.cer') | Out-Null
} finally {
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force -ErrorAction SilentlyContinue
    # When it is made, Windows also puts a copy in "Intermediate Certification Authorities". Delete that too
    foreach ($st in 'CA', 'Root', 'TrustedPublisher') {
        Get-ChildItem "Cert:\CurrentUser\$st" | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
if ($signProblem) { Fail $signProblem }
$left = @(Get-ChildItem Cert:\CurrentUser -Recurse | Where-Object { $_.PSObject.Properties['Thumbprint'] -and $_.Thumbprint -eq $cert.Thumbprint })
if ($left.Count) { Fail "使い捨ての証明書が、この PC に残っています (拇印 $($cert.Thumbprint))。証明書の管理 (certmgr.msc) で消してください。" }
# The driver was replaced, so make SHA256SUMS of the package again
$sumFile = Join-Path $pkg3 'SHA256SUMS'
$sumLines = foreach ($l in [IO.File]::ReadAllLines($sumFile, [Text.Encoding]::UTF8)) {
    if ($l -match '^([0-9a-f]{64})  (.+)$') {
        $rel = $Matches[2]
        '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $pkg3 $rel.Replace('/', '\')) -Algorithm SHA256).Hash.ToLower(), $rel
    }
}
[IO.File]::WriteAllText($sumFile, (($sumLines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vm-setup.cmd') -Destination (Join-Path $Together 'setup-vm.cmd')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vm-together.ps1') -Destination $Together
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'verify-install.ps1') -Destination $Together

# ---- Steps (UTF-8 with a BOM so that Notepad can open it) ----------------
$guide = [IO.File]::ReadAllText((Join-Path $Root 'docs\vm-test-guide.ja.md'), [Text.Encoding]::UTF8)
$guide = ($guide -replace "`r`n", "`n") -replace "`n", "`r`n"
[IO.File]::WriteAllText((Join-Path $Kit '手順.txt'), $guide, (New-Object Text.UTF8Encoding($true)))

# ---- zip ----------------------------------------------------------------
if (Test-Path -LiteralPath $Zip) { Remove-Item -LiteralPath $Zip -Force }
Compress-Archive -Path (Join-Path $Kit '*') -DestinationPath $Zip
$hash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLower()

Say 'できたもの'
Get-ChildItem -LiteralPath $Kit -Recurse -File | ForEach-Object {
    '{0,10:N0}  {1}' -f $_.Length, $_.FullName.Substring($Kit.Length + 1)
}
Write-Host ''
Write-Host "  フォルダ : $Kit"
Write-Host "  zip      : $Zip ($('{0:N0}' -f (Get-Item -LiteralPath $Zip).Length) バイト)"
Write-Host "  SHA-256  : $hash"
Write-Host "  ドライバ : $sysVer (x64、署名なし。仮想マシンの中でスクリプトがテスト用の署名を付ける)"
Write-Host "  配布物   : 1-agent\$($pkg[0].Name) (署名なし)"
Write-Host "             3-together\$($pkg[0].Name) (署名なし。ドライバは $sysVer、テスト用の署名)"
Write-Host "  証明書   : 3-together\sheepdog-vm-test.cer (拇印 $($cert.Thumbprint)、期限 $($cert.NotAfter.ToString('yyyy-MM-dd'))。鍵はこの PC から消した)"
Write-Host ''
Write-Host '確認用の一式です。配布しない。手順は 手順.txt (docs\vm-test-guide.ja.md)。' -ForegroundColor Yellow
