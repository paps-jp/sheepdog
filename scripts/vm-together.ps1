<#
  sheepdog: runs the agent together with the driver that does not have the Microsoft signature yet, to check them (virtual machines only).

  Round 1 (vm-isolate-test.ps1) runs the agent with the driver of the package.
  Round 2 (vm-isolation-test.ps1) checks the new driver without the agent.
  This round 3 runs the new driver and the agent as a pair, installed the same way as on the PC of a user organization
  (setup installs the driver with pnputil). It is to see that the combination works before the driver goes to Microsoft.

  Before you start:
    - A virtual machine. Secure Boot is off, and it was restarted after bcdedit /set testsigning on
    - At the start, neither sheepdog nor the driver is installed (start from the checkpoint "clean".
      After round 2, finish -Phase Uninstall and restart first)
    - This folder has the release package (sheepdog-...), sheepdog-vm-test.cer and verify-install.ps1
      (scripts\make-vm-kit.ps1 puts them in 3-together\)
    - An administrator PowerShell, on the console screen of the virtual machine

  Order (the section on round 3, "3 回目", in docs\vm-test-guide.ja.md):
    .\vm-together.ps1 -Phase Trust
        Makes this virtual machine trust the test certificate used on the driver in the package
    .\vm-together.ps1 -Phase Verify -Server http://<server>:8099 -Token XXXX-XXXX-XXXX
        The whole check: install -> check -> install again -> uninstall (verify-install.ps1 -TestSignedDriver)
    (restart -> install with setup-vm.cmd http://<server>:8099 and register)
    .\vm-together.ps1 -Phase Check
        The watching method is kernel, the driver version, one detection happens, force-stop through the agent,
        and stopping a process protected by Windows is refused
    .\vm-together.ps1 -Phase Untrust
        Removes the test certificate (not needed if you go back to the checkpoint)

  The results are appended to vm-together.log in the same folder. If there is any NG, the exit code is 1.
  Works in both Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Trust', 'Verify', 'Check', 'Untrust')]
    [string]$Phase,
    [string]$Server,
    [string]$Token
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'vm-together.log'
$cer = Join-Path $here 'sheepdog-vm-test.cer'
$agentSvc = 'sheepdog'
$sensorSvc = 'sheepdogsensor'
$script:ng = 0

function Say($m, $color = 'Gray') { Write-Host $m -ForegroundColor $color; Add-Content -Path $log -Value $m -Encoding UTF8 }
function Check([string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { Say "[OK] $what $detail" 'Green' } else { $script:ng++; Say "[NG] $what $detail" 'Red' }
}
function Note($m) { Say "     $m" 'DarkGray' }

# ---- Refuse if this is not a virtual machine (no argument to get around it) ----
$cs = Get-CimInstance Win32_ComputerSystem
$isVm = ($cs.Model -match 'Virtual|VMware|KVM|QEMU|VirtualBox|HVM') -or
        ($cs.Manufacturer -match 'QEMU|VMware|innotek|Xen|Parallels')
if (-not $isVm) {
    Write-Host "この PC ($($cs.Manufacturer) $($cs.Model)) は仮想マシンではないようです。実行しません。" -ForegroundColor Red
    Write-Host 'このスクリプトは、テスト用の証明書を PC に信頼させ、テスト用の署名のドライバを読み込みます。' -ForegroundColor Red
    exit 2
}
if ($here -like '\\*') {
    Write-Host "スクリプトが共有フォルダ ($here) の上にあります。仮想マシンのディスク (例: C:\vm-kit) にコピーしてから実行してください。" -ForegroundColor Red
    exit 2
}
# The place where the kit is made on the development PC (dist\vm-kit\...) is also inside the repository. Look at the parent folders up to the root
for ($d = $here; $d; $d = Split-Path -Parent $d) {
    if (Test-Path -LiteralPath (Join-Path $d '.git')) {
        Write-Host "リポジトリ ($d) の中から実行しようとしています (開発用の PC のようです)。実行しません。" -ForegroundColor Red
        exit 2
    }
}
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host '管理者の PowerShell で実行してください。' -ForegroundColor Red; exit 2 }

Say "===== $(Get-Date -Format s)  Phase=$Phase  PC=$env:COMPUTERNAME ($($cs.Model)) =====" 'Cyan'

# ---- Helpers -------------------------------------------------------------
# Under $ErrorActionPreference = 'Stop', Windows PowerShell 5.1 throws as soon as an external command writes
# one line to standard error (sheepdog.exe writes to standard error even when it succeeds). Use 'Continue' only here
function Invoke-Native([scriptblock]$block) {
    $ErrorActionPreference = 'Continue'
    & $block 2>&1 | ForEach-Object { "$_" }
}
function Get-SvcState([string]$name) {
    $out = @(Invoke-Native { sc.exe query $name })
    $text = $out -join "`n"
    if ($text -match '1060') { return 'ABSENT' }
    if ($text -match 'STATE\s*:\s*\d+\s+(\w+)') { return $Matches[1] }
    return 'UNKNOWN'
}
function Get-Package {
    $d = @(Get-ChildItem -LiteralPath $here -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'sheepdogw.exe') })
    if ($d.Count -ne 1) { throw "このフォルダに、配布物のフォルダ (sheepdog-...) が 1 つだけあるはず (いま $($d.Count) 個)。" }
    $d[0].FullName
}
function Get-TestCert {
    if (-not (Test-Path -LiteralPath $cer)) { throw "無い: $cer" }
    New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $cer
}
function Test-TestSigning {
    $boot = ''
    try { $boot = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions } catch { }
    $boot -match 'TESTSIGNING'
}
function Get-InstallDir {
    $d = $null
    try { $d = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\sheepdog' -ErrorAction Stop).InstallLocation } catch { }
    if (-not $d) { $d = Join-Path $env:ProgramFiles 'sheepdog' }
    $d.TrimEnd('\')
}
# Reads one value from status.json (a string or a number). An empty string if it is not there
function Get-Status([string]$name) {
    $f = Join-Path (Get-InstallDir) 'status.json'
    if (-not (Test-Path -LiteralPath $f)) { return '' }
    $t = ''
    try { $t = [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) } catch { return '' }
    if ($t -match ('"' + [regex]::Escape($name) + '"\s*:\s*"?([^",}\r\n]*)"?')) { return $Matches[1].Trim() }
    ''
}
function Get-UnixNow { [int64]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) }
# Does the detection record (data\alerts.jsonl) have a line with this rule and this process. Can read it even while the service is writing
function Test-AlertLine([string]$ruleId, [int]$procId) {
    $f = Join-Path (Get-InstallDir) 'data\alerts.jsonl'
    if (-not (Test-Path -LiteralPath $f)) { return $false }
    $text = ''
    try {
        $fs = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8); $text = $sr.ReadToEnd() } finally { $fs.Dispose() }
    } catch { return $false }
    foreach ($line in ($text -split "`n")) {
        if ($line.Contains('"rule_id":"' + $ruleId + '"') -and $line.Contains('"ProcessId":"' + $procId + '"')) { return $true }
    }
    $false
}

# Is the process protected by Windows (0 = no, 1 or more = PP / PPL, -1 = cannot read)
function Get-Protection([int]$procId) {
    if (-not ('SdTogether.Prot' -as [type])) {
        Add-Type -Namespace SdTogether -Name Prot -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
[DllImport("kernel32.dll")]
static extern bool CloseHandle(IntPtr h);
[DllImport("ntdll.dll")]
static extern int NtQueryInformationProcess(IntPtr h, int cls, ref byte info, int len, out int ret);
public static int Level(uint pid) {
    IntPtr h = OpenProcess(0x1000, false, pid);          // PROCESS_QUERY_LIMITED_INFORMATION
    if (h == IntPtr.Zero) return -1;
    byte b = 0; int ret;
    int st = NtQueryInformationProcess(h, 61, ref b, 1, out ret);   // ProcessProtectionInformation
    CloseHandle(h);
    return st != 0 ? -1 : (int)b;
}
'@
    }
    [SdTogether.Prot]::Level([uint32]$procId)
}

switch ($Phase) {

'Trust' {
    $pkg = Get-Package
    $c = Get-TestCert
    Say "配布物: $pkg"
    Say "テスト用の証明書: $($c.Subject) / 拇印 $($c.Thumbprint) / 期限 $($c.NotAfter.ToString('yyyy-MM-dd'))"
    Check 'テスト署名モードが有効' (Test-TestSigning) '(無効なら: セキュア ブートを切り、bcdedit /set testsigning on のあと再起動)'
    Check '証明書の期限が切れていない' ($c.NotAfter -gt (Get-Date)) '(切れていたら、開発用の PC で一式を作り直す)'
    # Only for this virtual machine: put our own certificate in the root and in "Trusted Publishers"
    foreach ($store in 'Root', 'TrustedPublisher') {
        Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
        Check "証明書を LocalMachine\$store に入れた" ([bool](Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Thumbprint -eq $c.Thumbprint }))
    }
    foreach ($n in 'sheepdog-sensor.sys', 'sheepdog-sensor.cat') {
        $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $pkg "driver\$n")
        $by = ''
        if ($s.SignerCertificate) { $by = $s.SignerCertificate.Thumbprint }
        Check "配布物の $n の署名が、この証明書で有効" ($s.Status -eq 'Valid' -and $by -eq $c.Thumbprint) "($($s.Status))"
    }
    $v = (Get-Item -LiteralPath (Join-Path $pkg 'driver\sheepdog-sensor.sys')).VersionInfo.FileVersion
    Say "配布物のドライバの版: $v"
    Note '次: .\vm-together.ps1 -Phase Verify -Server http://<サーバ>:8099 -Token <登録コード>'
}

'Verify' {
    if (-not $Server) { Say '-Server http://<サーバ>:8099 を付ける。' 'Yellow'; exit 1 }
    $pkg = Get-Package
    $vi = Join-Path $here 'verify-install.ps1'
    if (-not (Test-Path -LiteralPath $vi)) { throw "無い: $vi" }
    $vlog = Join-Path $here ("verify-install-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $a = @{ TestSignedDriver = $true; Server = $Server; PackageDir = $pkg; LogFile = $vlog }
    if ($Server -match '^http://') { $a.AllowHttp = $true }
    if ($Token) { $a.Token = $Token }
    Say "通し検証を流す (記録: $vlog)"
    & $vi @a
    $code = $LASTEXITCODE
    Check '通し検証の終了コードが 0 (NG なし)' ($code -eq 0) "(終了コード $code。くわしくは $vlog)"
    Note '取り外しのあと、ドライバは再起動までメモリに残ることがある。次へ進む前に、仮想マシンを再起動する'
    Note '次: 再起動 → setup-vm.cmd http://<サーバ>:8099 で入れて登録 → .\vm-together.ps1 -Phase Check'
}

'Check' {
    $dir = Get-InstallDir
    $exe = Join-Path $dir 'sheepdog.exe'
    if (-not (Test-Path -LiteralPath $exe)) { Say "sheepdog が入っていない ($exe が無い)。先に setup-vm.cmd で入れて登録する。" 'Yellow'; exit 1 }
    $pkg = Get-Package

    Check 'エージェントのサービスが動いている' ((Get-SvcState $agentSvc) -eq 'RUNNING')
    Check 'ドライバが動いている' ((Get-SvcState $sensorSvc) -eq 'RUNNING')

    # The loaded driver is the new version from the package (the old 1.0.0.0 is not left)
    $want = (Get-Item -LiteralPath (Join-Path $pkg 'driver\sheepdog-sensor.sys')).VersionInfo.FileVersion
    $img = ''
    try { $img = [string](Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$sensorSvc" -ErrorAction Stop).ImagePath } catch { }
    $path = $img -replace '^\\\?\?\\', ''
    if ($path -match '^\\SystemRoot\\(.+)$') { $path = Join-Path $env:windir $Matches[1] }
    elseif ($path -match '^System32\\') { $path = Join-Path $env:windir $path }
    $got = ''
    if ($path -and (Test-Path -LiteralPath $path)) { $got = (Get-Item -LiteralPath $path).VersionInfo.FileVersion }
    $verOk = ($got -eq $want)
    Check "読み込まれるドライバの版が、配布物と同じ ($want)" $verOk "(入っているファイル: $path / 版 '$got')"

    # Wait up to 60 seconds until the watching method becomes kernel
    $sensor = ''
    for ($n = 0; $n -lt 30; $n++) { $sensor = Get-Status 'sensor'; if ($sensor -eq 'kernel') { break }; Start-Sleep 2 }
    Check 'status.json: 見守りの方式が kernel (エージェントがドライバから受け取っている)' ($sensor -eq 'kernel') "(sensor = '$sensor')"
    $ok = Get-Status 'server_ok'
    $age = -1
    if ($ok -match '^\d+$' -and [int64]$ok -gt 0) { $age = (Get-UnixNow) - [int64]$ok }
    Check 'status.json: 管理サーバと話せている (5 分以内)' ($age -ge 0 -and $age -le 300) "(最後に話せたのは $age 秒前)"

    # Cause one detection. The command is only echo hi and does no harm (it matches the rule ps_encoded_hidden)
    # "The detection time became newer" alone would also be true for another detection. Look for a line in the detection record
    # with this rule and the id of the process just started
    $t0 = Get-UnixNow
    Say '検知を 1 つ起こす: powershell -w hidden -enc <echo hi> (画面に「不審な動きを見つけました」と出る)'
    $p = Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" `
            -ArgumentList '-w', 'hidden', '-enc', 'ZQBjAGgAbwAgAGgAaQA=' -PassThru
    $hit = $false
    for ($n = 0; $n -lt 30 -and -not $hit; $n++) { Start-Sleep 1; $hit = Test-AlertLine 'ps_encoded_hidden' $p.Id }
    Check "ドライバからのイベントがルールに掛かった (30 秒以内に、検知の記録に ps_encoded_hidden / pid $($p.Id) の行)" $hit
    $last = Get-Status 'last_high_at'
    Check '  状態ファイルの検知の時刻も新しくなった' ($last -match '^\d+$' -and [int64]$last -ge ($t0 - 2)) "(last_high_at = '$last')"
    Note '管理画面の「お知らせ」にも、この検知が届いていることを目で見る'

    # Force-stop through the agent (sheepdog.exe kill -> driver)
    $victim = Start-Process -FilePath "$env:windir\System32\ping.exe" -ArgumentList '-n 120 127.0.0.1' -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 500
    Check '止める相手 (自分で起こした ping.exe) が動いている' (-not $victim.HasExited) "(pid $($victim.Id))"
    $out = @(Invoke-Native { & $exe kill $victim.Id })
    $code = $LASTEXITCODE
    foreach ($l in $out) { Note $l }
    $killOk = ($code -eq 0)
    Check 'sheepdog.exe kill が終了コード 0' $killOk "(終了コード $code)"
    $killOk = $victim.WaitForExit(5000) -and $killOk
    Check '相手が終わった' $victim.HasExited
    if (-not $victim.HasExited) { try { $victim.Kill() } catch { } }
    Note "管理画面からも確かめるなら: もう 1 つ ping を起こし、その番号を「プログラムを止める」に入れる (下の手引き)"

    # A process protected by Windows is refused through the agent too.
    # Use only targets that do not bring Windows down if they do stop (Defender, Security Center, the licensing service)
    # Go on only when the version matches and the kill above worked
    $prot = $null
    if (-not ($verOk -and $killOk)) {
        Say '上の確認 (ドライバの版、ping の強制終了) が通っていないので、保護されたプロセスへの kill は送らない。' 'Yellow'
        $script:ng++
    }
    else {
    foreach ($name in 'MsMpEng', 'MpDefenderCoreService', 'NisSrv', 'SecurityHealthService', 'SgrmBroker', 'sppsvc') {
        foreach ($q in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            $lv = Get-Protection $q.Id
            if ($lv -gt 0) { $prot = [pscustomobject]@{ Id = $q.Id; Name = $q.ProcessName; Level = $lv }; break }
        }
        if ($prot) { break }
    }
    if (-not $prot) {
        Say '保護されたプロセスで、止まっても Windows が落ちないもの (Defender など) が見つからない。断ることは、ここでは確かめていない。' 'Yellow'
        Note '(ドライバだけの確認は、2 回目の -Phase Kill にある。確かめていないので NG に数える)'
        $script:ng++
    } else {
        Say ("保護されたプロセス ({0}、pid {1}、保護 0x{2:X2}) を sheepdog.exe kill に渡す。断れなければ、このプロセスが止まる (Windows は落ちない)。" -f $prot.Name, $prot.Id, $prot.Level)
        $out = @(Invoke-Native { & $exe kill $prot.Id })
        $code = $LASTEXITCODE
        foreach ($l in $out) { Note $l }
        # Exit code 4 is also returned for other failures. Look at the text for a refusal by the driver too (kill: refused)
        Check '保護されたプロセスへの kill を断る (終了コード 4、「kill: refused」)' ($code -eq 4 -and (($out -join "`n") -match 'kill: refused')) "(終了コード $code)"
        Start-Sleep -Milliseconds 500
        Check '  相手は動いたまま' ([bool](Get-Process -Id $prot.Id -ErrorAction SilentlyContinue))
        Note "管理画面からも確かめるなら: 番号 $($prot.Id) を「プログラムを止める」に入れると、「できませんでした (Windows が守っているプログラムか…)」と出るはず"
    }
    }
}

'Untrust' {
    $c = Get-TestCert
    foreach ($store in 'Root', 'TrustedPublisher') {
        Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Thumbprint -eq $c.Thumbprint } | Remove-Item -Force
        Check "証明書を LocalMachine\$store から外した" (-not (Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Thumbprint -eq $c.Thumbprint }))
    }
}

}

if ($script:ng -gt 0) { Say "NG が $($script:ng) 件。" 'Red'; exit 1 }
Say '終わり (NG なし)。' 'Green'
exit 0
