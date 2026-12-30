#requires -RunAsAdministrator
<#
  Checks the ARM64 build of driver 1.1.0.0 on ARM64 Windows (an ARM64 virtual machine in Azure, for example).
  Run it inside the kit that scripts\make-arm64-kit.ps1 makes (dist\arm64-kit).

  ★ Run only inside a virtual machine for testing. It turns on test signing mode and loads a driver that is not signed yet.
     It refuses to run on a PC that is not a virtual machine (for a real machine used only for tests: -ThisIsATestMachine <name of that PC>).

  Order (in an administrator PowerShell, or run the .cmd in the same folder with "Run as administrator"):
    1-prepare.cmd        Turns on test signing mode. Needs a restart
    2-run.cmd            Runs all the checks (about 10 minutes). The results are in arm64-result.txt, the logs in arm64-logs.zip
    3-verifier-on.cmd    (optional) Sets Driver Verifier on the sheepdog driver. Restart, then run 2-run.cmd again
    4-verifier-off.cmd   Removes Driver Verifier. Needs a restart

  What 2-run.cmd checks:
    A  This PC (is it ARM64, is it in test signing mode, is memory integrity running)
    B  The driver alone: the 13 lines of driver\vm-isolation-test.ps1, and stopping and starting it 10 times
    C  Install the driver the same way as on the PC of a user organization (pnputil and the INF, with a catalog), and see
       whether the x64 agent (it runs under emulation on ARM64 Windows) receives events from the ARM64 driver
       and can detect, force-stop a process, and refuse to stop a protected process
    D  Nothing is left after the cleanup
  The whole installation with registration to the management server (setup) is not checked here (this virtual machine can reach no management server).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Prepare', 'Run', 'VerifierOn', 'VerifierOff')]
    [string]$Stage,
    [string]$ThisIsATestMachine
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$result = Join-Path $here 'arm64-result.txt'
$svc = 'sheepdogsensor'
$script:ng = 0

function Say($m, $color = 'Gray') { Write-Host $m -ForegroundColor $color; Add-Content -Path $result -Value $m -Encoding UTF8 }
function Check([string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { Say "[OK] $what $detail" 'Green' } else { $script:ng++; Say "[NG] $what $detail" 'Red' }
}
function Note($m) { Say "     $m" 'DarkGray' }
function Invoke-Native([scriptblock]$block) { $ErrorActionPreference = 'Continue'; & $block 2>&1 | ForEach-Object { "$_" } }
function Get-SvcState([string]$name) {
    $q = (sc.exe query $name) -join "`n"
    if ($q -match 'STATE\s+:\s+\d+\s+(\w+)') { $Matches[1] } else { 'ABSENT' }
}
function Get-TestSigning { ((Invoke-Native { bcdedit.exe /enum '{current}' }) -join "`n") -match '(?im)^testsigning\s+Yes' }
function Get-StoreInfs {
    # The sheepdog INF in the driver store (oemNN.inf)
    $out = @(Invoke-Native { pnputil.exe /enum-drivers })
    $found = @(); $cur = $null
    foreach ($l in $out) {
        if ($l -match '(oem\d+\.inf)') { $cur = $Matches[1] }
        if ($l -match 'sheepdog-sensor\.inf' -and $cur) { $found += $cur; $cur = $null }
    }
    $found | Select-Object -Unique
}

# ---- Refuse if this is not a virtual machine -----------------------------
$cs = Get-CimInstance Win32_ComputerSystem
$isVm = ($cs.Model -match 'Virtual|VMware|KVM|QEMU|VirtualBox|HVM') -or
        ($cs.Manufacturer -match 'QEMU|VMware|innotek|Xen|Parallels')
if (-not $isVm -and $ThisIsATestMachine -ne $env:COMPUTERNAME) {
    Write-Host "この PC ($($cs.Manufacturer) $($cs.Model)) は仮想マシンではないようです。実行しません。" -ForegroundColor Red
    Write-Host "テスト専用の実機で動かすときだけ: -ThisIsATestMachine $env:COMPUTERNAME" -ForegroundColor Yellow
    exit 2
}
for ($d = $here; $d; $d = Split-Path -Parent $d) {
    if (Test-Path -LiteralPath (Join-Path $d '.git')) {
        Write-Host "リポジトリ ($d) の中から実行しようとしています (開発用の PC のようです)。実行しません。" -ForegroundColor Red
        exit 2
    }
}
$os = Get-CimInstance Win32_OperatingSystem
# Receive the output of child processes as UTF-8 (cannot be set in a session without a window, so a failure is ignored)
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
Say "===== $(Get-Date -Format s)  Stage=$Stage  PC=$env:COMPUTERNAME ($($cs.Model))  $($os.Caption) $($os.Version)  $env:PROCESSOR_ARCHITECTURE =====" 'Cyan'

switch ($Stage) {

'Prepare' {
    $sb = try { [bool](Confirm-SecureBootUEFI) } catch { $false }
    Note "セキュア ブート: $(if ($sb) { '有効' } else { '無効' })"
    if ($sb) {
        Say 'セキュア ブートが有効なので、テスト署名モードにできない。仮想マシンを作るときの「セキュリティの種類」を Standard にするか、' 'Yellow'
        Say 'Azure のポータルの 構成 → セキュリティの種類 で「セキュア ブート」を外してから、やり直す。' 'Yellow'
        exit 1
    }
    if (Get-TestSigning) { Say 'テスト署名モードは、もう有効。次は 2-run.cmd' 'Green'; exit 0 }
    $out = @(Invoke-Native { bcdedit.exe /set testsigning on })
    foreach ($l in $out) { Note $l }
    if ($LASTEXITCODE -ne 0) { Say 'テスト署名モードにできなかった。' 'Red'; exit 1 }
    Say 'テスト署名モードにした。再起動してから 2-run.cmd を流す (再起動: shutdown /r /t 0)。' 'Green'
}

'VerifierOn' {
    foreach ($l in @(Invoke-Native { verifier.exe /flags 0x020209BB /driver sheepdog-sensor.sys }) | Where-Object { $_ -match 'Flags|sheepdog|\[X\]' }) { Note $l }
    Say 'Driver Verifier を設定した。再起動してから 2-run.cmd をもう一度流す。終わったら 4-verifier-off.cmd。' 'Green'
}
'VerifierOff' {
    foreach ($l in @(Invoke-Native { verifier.exe /reset }) | Select-Object -First 3) { Note $l }
    Say 'Driver Verifier を外した。再起動で効く。' 'Green'
}

'Run' {
    $driverDir = Join-Path $here 'driver'
    $pkgDir = Join-Path $here 'pkg'
    $agentExe = Join-Path $here 'agent\sheepdog.exe'
    $cer = Join-Path $pkgDir 'sheepdog-vm-test.cer'
    $agentProc = $null
    $certIn = $false
    try {
        # ---- A This PC ---------------------------------------------------
        Say '--- A この PC のこと' 'Cyan'
        Check 'テスト署名モードが有効' (Get-TestSigning) '(無効なら 1-prepare.cmd のあと再起動)'
        $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
        Note "メモリ整合性 (HVCI): $(if ($dg -and ($dg.SecurityServicesRunning -contains 2)) { '動いている' } else { '動いていない' }) (VBS の状態 $($dg.VirtualizationBasedSecurityStatus))"
        Note "Driver Verifier: $(((Invoke-Native { verifier.exe /querysettings }) | Where-Object { $_ -match 'Verifier Flags' }) -join '')"
        Note "起動した時刻: $($os.LastBootUpTime.ToString('s'))"
        $sysA = Join-Path $driverDir 'sheepdog-sensor.sys'
        $b = [IO.File]::ReadAllBytes($sysA); $pe = [BitConverter]::ToInt32($b, 0x3C); $machine = [BitConverter]::ToUInt16($b, $pe + 4)
        # The real kit is the one for ARM64. The x64 kit (make-arm64-kit.ps1 -Arch amd64) is for a rehearsal of this script itself
        $want = @{ 0xAA64 = 'ARM64'; 0x8664 = 'AMD64' }[[int]$machine]
        Check 'この Windows が、一式のドライバと同じ種類' ($want -and $env:PROCESSOR_ARCHITECTURE -eq $want) ("(Windows: {0} / {1}、ドライバ: 0x{2:X4}、版 {3})" -f $env:PROCESSOR_ARCHITECTURE, (Get-CimInstance Win32_Processor | Select-Object -First 1).Name, $machine, (Get-Item $sysA).VersionInfo.FileVersion)
        if ($machine -ne 0xAA64) { Note 'ARM64 用の一式ではない (予行)。ARM64 の確認にはならない' }
        $b = [IO.File]::ReadAllBytes($agentExe); $pe = [BitConverter]::ToInt32($b, 0x3C); $am = [BitConverter]::ToUInt16($b, $pe + 4)
        Note ("エージェントの exe: machine 0x{0:X4} (0x8664 = x64。ARM64 の Windows ではエミュレーションで動く)" -f $am)
        Check '始める前、sheepdog のドライバが入っていない' ((Get-SvcState $svc) -eq 'ABSENT' -and @(Get-StoreInfs).Count -eq 0) "(サービス $(Get-SvcState $svc)、ドライバストア $(@(Get-StoreInfs).Count) 件)"
        if ($script:ng) { throw '前提がそろっていない' }

        # ---- B The driver alone ------------------------------------------
        Say '--- B ドライバだけ (driver\vm-isolation-test.ps1)' 'Cyan'
        $steps = @(
            @('Install'), @('Info'), @('Acl'), @('Events'), @('Config'), @('Image'), @('Kill'), @('Kill', '-TryCritical'),
            @('Legacy'), @('StaleRecord'), @('Unload'), @('Config')
        )
        $test = Join-Path $driverDir 'vm-isolation-test.ps1'
        function Run-Phase([string[]]$a) {
            $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $test, '-Phase') + $a
            $o = @(Invoke-Native { powershell.exe @argv })
            $rc = $LASTEXITCODE
            # Judge by the exit code (0 = all OK) and the number of [NG] lines. The Japanese output of the child process can be
            # garbled, depending on the code page of the window, so do not judge by the text (the full text is in driver\vm-isolation-test.log)
            $ngLines = @($o | Where-Object { $_ -match '^\[NG\]' })
            $okLines = @($o | Where-Object { $_ -match '^\[OK\]' })
            $good = ($rc -eq 0 -and $ngLines.Count -eq 0 -and $okLines.Count -gt 0)
            Check ("ドライバ: {0}" -f ($a -join ' ')) $good "(終了コード $rc、OK $($okLines.Count) 行、NG $($ngLines.Count) 行)"
            foreach ($l in $ngLines) { Note $l }
            if (-not $good) { foreach ($l in ($o | Where-Object { $_.Trim() } | Select-Object -Last 4)) { Note $l } }
        }
        foreach ($s in $steps) { Run-Phase $s }
        $good = 0
        for ($i = 1; $i -le 10; $i++) {
            1..15 | ForEach-Object { $p = Start-Process cmd.exe -ArgumentList '/c', 'ver' -WindowStyle Hidden -PassThru; $null = $p.WaitForExit(3000) }
            $null = Invoke-Native { sc.exe stop $svc }; Start-Sleep -Milliseconds 800; $s1 = Get-SvcState $svc
            $null = Invoke-Native { sc.exe start $svc }; Start-Sleep -Milliseconds 800; $s2 = Get-SvcState $svc
            if ($s1 -eq 'STOPPED' -and $s2 -eq 'RUNNING') { $good++ } else { Note "くり返し ${i}: 止めたあと $s1、起こしたあと $s2" }
        }
        Check 'ドライバ: 止める・起こすのくり返し 10 回' ($good -eq 10) "($good 回成功)"
        Run-Phase @('Uninstall')
        Check 'ドライバだけの確認のあと、サービスが残っていない' ((Get-SvcState $svc) -eq 'ABSENT') "($(Get-SvcState $svc))"

        # ---- C Install with the INF and run with the x64 agent -----------
        Say '--- C pnputil と INF で入れ、x64 のエージェントと動かす' 'Cyan'
        foreach ($st in 'Root', 'TrustedPublisher') { $null = Invoke-Native { certutil.exe -f -addstore $st $cer } }
        $certIn = $true
        foreach ($n in 'sheepdog-sensor.sys', 'sheepdog-sensor.cat') {
            $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $pkgDir $n)
            Check "配布物の $n の署名が、テスト用の証明書で有効" ($sig.Status -eq 'Valid') "($($sig.Status))"
        }
        # The same call as in the product (src\install.c)
        $inf = Join-Path $pkgDir 'sheepdog-sensor.inf'
        $o = @(Invoke-Native { pnputil.exe /add-driver $inf /install })
        $rc = $LASTEXITCODE
        Check 'pnputil /add-driver /install が成功 (0 / 3010 / 259)' ($rc -in 0, 3010, 259) "(終了コード $rc)"
        if ($rc -notin 0, 3010, 259) { foreach ($l in ($o | Where-Object { $_.Trim() } | Select-Object -Last 6)) { Note $l } }
        Check 'ドライバのサービスができた' ((Get-SvcState $svc) -ne 'ABSENT') "($(Get-SvcState $svc))"
        Note "ドライバストア: $((Get-StoreInfs) -join ', ')"
        if ((Get-SvcState $svc) -ne 'RUNNING') { $null = Invoke-Native { sc.exe start $svc }; Start-Sleep 1 }
        Check 'ドライバが RUNNING' ((Get-SvcState $svc) -eq 'RUNNING') "($(Get-SvcState $svc))"
        $flt = @(Invoke-Native { fltmc.exe filters }) | Where-Object { $_ -match $svc }
        Check 'minifilter として見えている (fltmc)' (@($flt).Count -gt 0) "($(($flt -join ' ') -replace '\s+', ' '))"

        # Run the agent without registration, reading from the driver
        $alerts = Join-Path (Split-Path -Parent $agentExe) 'alerts.jsonl'
        Remove-Item -LiteralPath $alerts -Force -ErrorAction SilentlyContinue
        $errFile = Join-Path $here 'agent-console.txt'
        $agentProc = Start-Process -FilePath $agentExe -ArgumentList 'console', '--source', 'kernel' -WindowStyle Hidden -PassThru `
                        -RedirectStandardError $errFile -RedirectStandardOutput (Join-Path $here 'agent-console-out.txt')
        Start-Sleep 5
        Check 'x64 のエージェントが、ドライバにつないで動き続けている' (-not $agentProc.HasExited) "(pid $($agentProc.Id))"
        $active = (Get-Content -LiteralPath $errFile -ErrorAction SilentlyContinue) -match 'kernel sensor active'
        Check 'エージェントの記録に「kernel sensor active」' ([bool]$active) ''
        # Cause one detection
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('echo hi'))
        $t = Start-Process powershell.exe -ArgumentList '-w', 'hidden', '-enc', $enc -PassThru
        $hit = $false
        for ($i = 0; $i -lt 60 -and -not $hit; $i++) {
            Start-Sleep -Milliseconds 500
            $hit = (Test-Path -LiteralPath $alerts) -and [bool](Select-String -LiteralPath $alerts -SimpleMatch 'ps_encoded_hidden' -Quiet)
        }
        Check 'ドライバからのイベントが、エージェントのルールに掛かった (ps_encoded_hidden)' $hit "(起こした pid $($t.Id))"
        Start-Sleep 4
        $selfmon = (Get-Content -LiteralPath $errFile -ErrorAction SilentlyContinue) -match 'self-monitor: callbacks intact'
        Check 'エージェントの自己点検 (プロセスの生成と、開く操作の通知が届く)' ([bool]$selfmon) ''
        # Driver loads: the agent asks the driver for them when it starts, and what arrives must match a rule.
        # Put a copy of the Windows Beep driver in the user's folder, under a name known for abuse, and load it
        # (the contents are the Windows driver itself. Only the name and the place match the rule).
        $asked = (Get-Content -LiteralPath $errFile -ErrorAction SilentlyContinue) -match 'driver loads are reported'
        Check 'エージェントが、ドライバの読み込みも知らせるようドライバに頼んだ' ([bool]$asked) ''
        $drvDir = Join-Path $env:PUBLIC 'sheepdog-drvtest'
        $drvCopy = Join-Path $drvDir 'truesight.sys'
        $drvSvc = 'sdcheckdrv'
        $beepSys = Join-Path $env:SystemRoot 'System32\drivers\beep.sys'
        $beepWas = Get-SvcState 'beep'
        if ($beepWas -eq 'ABSENT' -or -not (Test-Path -LiteralPath $beepSys)) {
            Note 'Beep ドライバが無いので、ドライバの読み込みのルールは確かめていない'
        } else {
            try {
                $null = New-Item -ItemType Directory -Force -Path $drvDir
                Copy-Item -LiteralPath $beepSys -Destination $drvCopy -Force
                if ($beepWas -eq 'RUNNING') { $null = Invoke-Native { sc.exe stop beep }; Start-Sleep 1 }
                $null = Invoke-Native { sc.exe create $drvSvc type= kernel start= demand binPath= $drvCopy }
                $null = Invoke-Native { sc.exe start $drvSvc }; $rcStart = $LASTEXITCODE
                $hitName = $false; $hitPath = $false
                for ($i = 0; $i -lt 40 -and -not ($hitName -and $hitPath); $i++) {
                    Start-Sleep -Milliseconds 500
                    if (Test-Path -LiteralPath $alerts) {
                        $hitName = [bool](Select-String -LiteralPath $alerts -SimpleMatch 'drv_known_abused' -Quiet)
                        $hitPath = [bool](Select-String -LiteralPath $alerts -SimpleMatch 'drv_user_path' -Quiet)
                    }
                }
                Check '利用者のフォルダからのドライバの読み込みが、ルールに掛かった (drv_user_path)' $hitPath "(sc start の終了コード $rcStart)"
                Check '悪用で知られた名前のドライバの読み込みが、ルールに掛かった (drv_known_abused)' $hitName ''
                $line = Select-String -LiteralPath $alerts -SimpleMatch 'drv_user_path' -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($line) { Note ($line.Line.Substring(0, [Math]::Min(400, $line.Line.Length))) }
            } finally {
                $null = Invoke-Native { sc.exe stop $drvSvc }; Start-Sleep 1
                $null = Invoke-Native { sc.exe delete $drvSvc }
                Remove-Item -LiteralPath $drvDir -Recurse -Force -ErrorAction SilentlyContinue
                if ($beepWas -eq 'RUNNING') { $null = Invoke-Native { sc.exe start beep } }
            }
            Check '確かめに使ったドライバの写しとサービスが残っていない、Beep は元の状態' ((Get-SvcState $drvSvc) -eq 'ABSENT' -and -not (Test-Path -LiteralPath $drvDir) -and (Get-SvcState 'beep') -eq $beepWas) "(Beep: $(Get-SvcState 'beep'))"
        }
        # Force-stop
        $ping = Start-Process ping.exe -ArgumentList '-n', '600', '127.0.0.1' -WindowStyle Hidden -PassThru
        Start-Sleep 1
        $o = @(Invoke-Native { & $agentExe kill $ping.Id }); $rc = $LASTEXITCODE
        Start-Sleep 1
        Check 'sheepdog.exe kill が終了コード 0 で、相手が終わった' ($rc -eq 0 -and $ping.HasExited) "(終了コード $rc)"
        foreach ($l in $o) { Note $l }
        $prot = Get-Process MsMpEng -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($prot) {
            $o = @(Invoke-Native { & $agentExe kill $prot.Id }); $rc = $LASTEXITCODE
            Check '保護されたプロセス (MsMpEng) への kill を断り、相手は動いたまま' ($rc -ne 0 -and [bool](Get-Process -Id $prot.Id -ErrorAction SilentlyContinue)) "(終了コード $rc)"
            foreach ($l in $o) { Note $l }
        } else { Note 'MsMpEng が居ないので、保護されたプロセスを断ることは確かめていない (B の Kill では確かめている)' }
        Stop-Process -Id $agentProc.Id -Force -ErrorAction SilentlyContinue; $agentProc = $null
        Start-Sleep 1

        # ---- D Cleanup ---------------------------------------------------
        Say '--- D 片付け' 'Cyan'
        $null = Invoke-Native { fltmc.exe unload $svc }; Start-Sleep 1
        Check 'fltmc unload でドライバが止まる' ((Get-SvcState $svc) -in 'STOPPED', 'ABSENT') "($(Get-SvcState $svc))"
        foreach ($oem in @(Get-StoreInfs)) {
            $null = Invoke-Native { pnputil.exe /delete-driver $oem /uninstall /force }
            Note "pnputil /delete-driver $oem → 終了コード $LASTEXITCODE"
        }
        if ((Get-SvcState $svc) -ne 'ABSENT') { $null = Invoke-Native { sc.exe delete $svc } }
        Check 'サービスが無い' ((Get-SvcState $svc) -eq 'ABSENT') "($(Get-SvcState $svc))"
        Check 'ドライバストアに残っていない' (@(Get-StoreInfs).Count -eq 0) "($(@(Get-StoreInfs).Count) 件)"
        Check '読み込まれたままになっていない (fltmc)' (@(@(Invoke-Native { fltmc.exe filters }) | Where-Object { $_ -match $svc }).Count -eq 0) ''
        Note "青い画面の記録: minidump $(@(Get-ChildItem C:\Windows\Minidump -ErrorAction SilentlyContinue).Count) 件、MEMORY.DMP $(Test-Path C:\Windows\MEMORY.DMP)"
        Note "Driver Verifier の数字: $((@(Invoke-Native { verifier.exe /query }) | Where-Object { $_ -match 'sheepdog|Pool Allocations Attempted|Failed:' } | ForEach-Object { $_.Trim() }) -join ' / ')"
    }
    catch {
        $script:ng++
        Say "[NG] 途中で止まった: $($_.Exception.Message)" 'Red'
    }
    finally {
        if ($agentProc) { Stop-Process -Id $agentProc.Id -Force -ErrorAction SilentlyContinue }
        if ($certIn) {
            $thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2($cer)).Thumbprint
            foreach ($st in 'Root', 'TrustedPublisher') { $null = Invoke-Native { certutil.exe -delstore $st $thumb } }
        }
        # Collect the logs to take back
        $zip = Join-Path $here 'arm64-logs.zip'
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        $files = @($result, (Join-Path $driverDir 'vm-isolation-test.log'), (Join-Path $here 'agent-console.txt'), (Join-Path (Split-Path -Parent $agentExe) 'alerts.jsonl')) | Where-Object { Test-Path -LiteralPath $_ }
        if ($files.Count) { Compress-Archive -LiteralPath $files -DestinationPath $zip -Force }
    }
    if ($script:ng) { Say "終わり (NG $($script:ng) 件)。arm64-result.txt と arm64-logs.zip を持ち帰る。" 'Red'; exit 1 }
    Say '終わり (NG なし)。arm64-result.txt と arm64-logs.zip を持ち帰る。' 'Green'
}
}
exit 0
