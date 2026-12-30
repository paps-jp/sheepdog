#requires -RunAsAdministrator
<#
  Checks isolation by the agent (src\isolate.c) on a real machine.

  ★ Run only inside a virtual machine for testing. This script really isolates the PC it runs on
     from the network. It refuses to run on a PC that is not a virtual machine.
     (To check on a real machine used only for tests: -ThisIsATestMachine <name of that PC>)

  Before you start: sheepdog is installed (setup) and the service sheepdog is running.
        The driver may be there or not (isolation does not use the driver).
        Make a checkpoint of the virtual machine first.
        Use the console screen of the virtual machine (Remote Desktop is cut off the moment it is isolated).
        Put the script on the disk of the virtual machine (from a shared folder, it cannot write the log after isolation).

  Order (one line at a time; look at the result before going on):
    .\vm-isolate-test.ps1 -Phase Check              requirements, and the permissions of the key that holds the record
    .\vm-isolate-test.ps1 -Phase Isolate            isolate and check the network
    .\vm-isolate-test.ps1 -Phase Dhcp               addresses can be renewed during isolation (IPv4 / IPv6)
    .\vm-isolate-test.ps1 -Phase ServiceRestart     stopping the service opens the network, starting it closes it
    .\vm-isolate-test.ps1 -Phase Crash              a service crash opens it, the automatic restart closes it (waits about 1 minute)
    Restart-Computer                                restart
    .\vm-isolate-test.ps1 -Phase AfterReboot        still isolated after the restart
    .\vm-isolate-test.ps1 -Phase Release            release
    .\vm-isolate-test.ps1 -Phase OnWithoutService   isolate on is refused while the service is stopped
    .\vm-isolate-test.ps1 -Phase OffWithoutService  isolate off deletes the record while the service is stopped
    .\vm-isolate-test.ps1 -Phase UninstallIsolated  uninstalling while isolated brings the network back (sheepdog is removed)

  -Server   the host that must be reachable during isolation (the management server), as host:port. Without it, the registered server is used
  -Control  a host that must not be reachable during isolation. The default is www.microsoft.com:443
  The results are appended to vm-isolate-test.log in the same folder. If there is any NG, the exit code is 1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Check', 'Isolate', 'Dhcp', 'ServiceRestart', 'Crash', 'AfterReboot', 'Release',
                 'OnWithoutService', 'OffWithoutService', 'UninstallIsolated')]
    [string]$Phase,
    [string]$Server,
    [string]$Control = 'www.microsoft.com:443',
    [string]$ControlHttp = 'www.msftconnecttest.com:80',
    [string]$ThisIsATestMachine
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$agentSvc = 'sheepdog'
$regKey = 'HKLM:\SOFTWARE\sheepdog'
$log = Join-Path $here 'vm-isolate-test.log'
$script:ng = 0

function Say($m, $color = 'Gray') { Write-Host $m -ForegroundColor $color; Add-Content -Path $log -Value $m -Encoding UTF8 }
function Check([string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { Say "[OK] $what $detail" 'Green' } else { $script:ng++; Say "[NG] $what $detail" 'Red' }
}
function Note($m) { Say "     $m" 'DarkGray' }

# ---- Refuse if this is not a virtual machine -----------------------------
$cs = Get-CimInstance Win32_ComputerSystem
$isVm = ($cs.Model -match 'Virtual|VMware|KVM|QEMU|VirtualBox|HVM') -or
        ($cs.Manufacturer -match 'QEMU|VMware|innotek|Xen|Parallels')
if (-not $isVm -and $ThisIsATestMachine -ne $env:COMPUTERNAME) {
    Write-Host "この PC ($($cs.Manufacturer) $($cs.Model)) は仮想マシンではないようです。実行しません。" -ForegroundColor Red
    Write-Host 'このスクリプトは PC のネットワークを切り離します。仕事で使っている PC では動かさないでください。' -ForegroundColor Red
    Write-Host "テスト専用の実機で動かすときだけ: -ThisIsATestMachine $env:COMPUTERNAME" -ForegroundColor Yellow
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
        Write-Host '一式 (dist\vm-kit.zip) を仮想マシンへ運び、そこで実行してください。' -ForegroundColor Red
        exit 2
    }
}
if ($env:SESSIONNAME -like 'RDP-*' -and $Phase -ne 'Check') {
    Write-Host 'リモートデスクトップで入っています。切り離すと、この接続が切れます。' -ForegroundColor Red
    Write-Host '仮想マシンのコンソールの画面 (Proxmox のコンソール、Hyper-V の接続) から入り直して実行してください。' -ForegroundColor Red
    exit 2
}
Say "===== $(Get-Date -Format s)  Phase=$Phase  PC=$env:COMPUTERNAME ($($cs.Model)) =====" 'Cyan'

# ---- Tools ---------------------------------------------------------------
function Get-InstallDir {
    $d = Join-Path $env:ProgramFiles 'sheepdog'
    if (-not (Test-Path (Join-Path $d 'sheepdog.exe'))) { throw "sheepdog が導入されていない: $d" }
    $d
}
# When $ErrorActionPreference = 'Stop', Windows PowerShell 5.1 throws as soon as an external command writes
# one line to standard error (sheepdog.exe writes to standard error even when it succeeds). Use 'Continue' only here
function Invoke-Native([scriptblock]$block) {
    $ErrorActionPreference = 'Continue'
    & $block 2>&1 | ForEach-Object { "$_" }
}
function Invoke-Agent([string[]]$agentArgs) {
    $exe = Join-Path (Get-InstallDir) 'sheepdog.exe'
    $out = @(Invoke-Native { & $exe @agentArgs })
    $code = $LASTEXITCODE
    foreach ($l in $out) { Note $l }
    $code
}
function Get-SvcState([string]$name) {
    $q = (sc.exe query $name) -join "`n"
    if ($q -match 'STATE\s+:\s+\d+\s+(\w+)') { $Matches[1] } else { 'ABSENT' }
}
function Wait-Svc([string]$want, [int]$sec = 30) {
    for ($i = 0; $i -lt $sec * 2; $i++) { if ((Get-SvcState $agentSvc) -eq $want) { return $true }; Start-Sleep -Milliseconds 500 }
    $false
}
function Split-HostPort([string]$hp) {
    if ($hp -notmatch '^(?<h>.+):(?<p>\d+)$') { throw "host:port の形で指定する: $hp" }
    @{ Host = $Matches.h.Trim('[', ']'); Port = [int]$Matches.p }
}
function Test-Tcp([string]$h, [int]$p, [int]$ms = 5000) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($h, $p)
        return ($t.Wait($ms) -and $c.Connected)
    } catch { return $false } finally { $c.Close() }
}
# The address of a host reachable over IPv6 ($null if there is none). Look it up before isolation
function Resolve-V6([string]$h) {
    try { @([Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetworkV6' })[0] } catch { $null }
}
function Test-Tcp6($addr, [int]$p, [int]$ms = 5000) {
    if (-not $addr) { return $false }
    $c = New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6)
    try {
        $t = $c.ConnectAsync($addr, $p)
        return ($t.Wait($ms) -and $c.Connected)
    } catch { return $false } finally { $c.Close() }
}
function Test-Loopback {
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $l.Start()
    try { return (Test-Tcp '127.0.0.1' ([int]$l.LocalEndpoint.Port) 3000) } finally { $l.Stop() }
}
function Test-Dns {
    try { Clear-DnsClientCache; [Net.Dns]::GetHostAddresses('www.msftconnecttest.com') | Out-Null; $true } catch { $false }
}
function Get-FilterCount {
    $f = Join-Path $env:TEMP 'sd-wfp-filters.xml'
    $null = Invoke-Native { netsh.exe wfp show filters file="$f" }
    if (-not (Test-Path $f)) { return -1 }
    $n = ([regex]::Matches((Get-Content $f -Raw), 'sheepdog isolate</name>')).Count
    Remove-Item $f -Force -ErrorAction SilentlyContinue
    $n
}
function Get-Rec([string]$name) {
    $p = Get-ItemProperty -Path $regKey -ErrorAction SilentlyContinue
    if (-not $p) { return $null }
    $p.$name
}
function Get-StatusIsolated {
    $f = Join-Path (Get-InstallDir) 'status.json'
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    try { ([IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) | ConvertFrom-Json).isolated } catch { $null }
}
function Get-ServerHostPort {
    if ($Server) { return $Server }
    $u = Get-Rec 'ServerUrl'
    if (-not $u) { return $null }
    try {
        $uri = [Uri]$u
        '{0}:{1}' -f $uri.Host, $uri.Port
    } catch { $null }
}
function Test-Outside { $c = Split-HostPort $Control; Test-Tcp $c.Host $c.Port 5000 }

# What must be true during isolation. Wait a little until it takes effect
function Assert-Isolated {
    $blocked = $false
    for ($i = 0; $i -lt 20 -and -not $blocked; $i++) { $blocked = -not (Test-Outside); if (-not $blocked) { Start-Sleep -Milliseconds 500 } }
    Check "外 ($Control) には届かない" $blocked
    Check 'ループバック (127.0.0.1) に届く' (Test-Loopback)
    Check '名前解決 (DNS) ができる' (Test-Dns)
    $s = Get-ServerHostPort
    if ($s) { $sp = Split-HostPort $s; Check "管理サーバ ($s) には届く" (Test-Tcp $sp.Host $sp.Port 8000) }
    else { Note '管理サーバが分からない (-Server も登録も無い) ので、到達は確かめていない' }
    $n = Get-FilterCount
    Check 'WFP に sheepdog のフィルタが入っている' ($n -ge 16) "($n 本。全ブロック 4 + 許可 12 + 管理サーバの分)"
    Check '記録: Isolate = 1、IsolateApplied = 1' ((Get-Rec 'Isolate') -eq 1 -and (Get-Rec 'IsolateApplied') -eq 1) "(Isolate=$(Get-Rec 'Isolate') Applied=$(Get-Rec 'IsolateApplied') Error=$(Get-Rec 'IsolateError'))"
    Check '状態ファイル: isolated = 1' ((Get-StatusIsolated) -eq '1')
}
# What must be true when not isolated
function Assert-Open([string]$why) {
    $open = $false
    for ($i = 0; $i -lt 20 -and -not $open; $i++) { $open = Test-Outside; if (-not $open) { Start-Sleep -Milliseconds 500 } }
    Check "外 ($Control) に届く ($why)" $open
    $n = Get-FilterCount
    Check 'WFP に sheepdog のフィルタが無い' ($n -eq 0) "($n 本)"
}
function Require-Running {
    if ((Get-SvcState $agentSvc) -ne 'RUNNING') { throw "サービス $agentSvc が動いていない。sc start $agentSvc してからやり直す" }
}

switch ($Phase) {

'Check' {
    $d = Get-InstallDir
    Say ("sheepdog: {0}" -f (@(Invoke-Native { & (Join-Path $d 'sheepdog.exe') version }) -join ' '))
    Check "サービス $agentSvc が動いている" ((Get-SvcState $agentSvc) -eq 'RUNNING') "($(Get-SvcState $agentSvc))"
    Note "ドライバ sheepdogsensor: $(Get-SvcState 'sheepdogsensor') (切り離しには使わない)"
    Check "外 ($Control) に届く (始める前)" (Test-Outside)
    $s = Get-ServerHostPort
    if ($s) { $sp = Split-HostPort $s; Check "管理サーバ ($s) に届く (始める前)" (Test-Tcp $sp.Host $sp.Port 8000) }
    Check '始める前は切り離されていない' ((Get-FilterCount) -eq 0 -and (Get-Rec 'Isolate') -ne 1)
    # Only administrators and SYSTEM can write the record. If ordinary users could, they could isolate and release as they like
    $acl = Get-Acl -Path $regKey
    # SYSTEM, Administrators, TrustedInstaller and CREATOR OWNER may write. The names change with the language of Windows, so compare by SID
    $okSid = '^(S-1-5-18|S-1-5-32-544|S-1-3-0|S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)$'
    $write = [int]([Security.AccessControl.RegistryRights]'SetValue, CreateSubKey, Delete, ChangePermissions, TakeOwnership') -bor 0x50000000   # generic "all" and "write" too
    $bad = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notmatch $okSid -and (([int]$_.RegistryRights) -band $write) -ne 0
    })
    foreach ($a in $acl.Access) { Note ("{0}  {1}  {2}" -f $a.IdentityReference.Value, $a.AccessControlType, $a.RegistryRights) }
    Check '記録のキーに、管理者と SYSTEM 以外が書ける権限が無い' ($bad.Count -eq 0) (($bad | ForEach-Object { $_.IdentityReference.Value }) -join ', ')
}

'Isolate' {
    Require-Running
    Check "外 ($Control) に届く (切り離す前)" (Test-Outside)
    # Keep one connection that was open before isolation
    $h = Split-HostPort $ControlHttp
    $old = New-Object Net.Sockets.TcpClient
    $oldOk = $false
    try { $oldOk = $old.ConnectAsync($h.Host, $h.Port).Wait(5000) -and $old.Connected } catch { }
    $c6 = Split-HostPort $Control
    $a6 = Resolve-V6 $c6.Host
    $v6before = Test-Tcp6 $a6 $c6.Port 5000
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $code = Invoke-Agent @('isolate', 'on')
    Check 'sheepdog isolate on が終了コード 0' ($code -eq 0) "(終了コード $code、$([int]$sw.Elapsed.TotalMilliseconds) ms)"
    if ($oldOk) {
        $alive = $false
        try {
            $st = $old.GetStream(); $st.ReadTimeout = 5000
            $req = [Text.Encoding]::ASCII.GetBytes("GET /connecttest.txt HTTP/1.1`r`nHost: $($h.Host)`r`nConnection: close`r`n`r`n")
            $st.Write($req, 0, $req.Length)
            $buf = New-Object byte[] 256
            $alive = ($st.Read($buf, 0, 256) -gt 0)
        } catch { $alive = $false }
        Check '切り離す前から繋がっていた接続も止まる' (-not $alive)
    } else { Note "切り離す前の接続 ($ControlHttp) を作れなかったので、既存の接続が止まるかは確かめていない" }
    $old.Close()
    Assert-Isolated
    if ($v6before) { Check "外 ($Control) には IPv6 でも届かない" (-not (Test-Tcp6 $a6 $c6.Port 5000)) "($a6)" }
    else { Note "切り離す前から、外 ($Control) に IPv6 では届かない。IPv6 を止めているかは、この仮想マシンでは確かめられない" }
    Note 'ローカル画面 (時計の横の盾) に、切り離し中の表示が出ているかを目で確かめる'
    Note '管理画面から解除を送って解けるかは、-Phase Release の代わりに管理画面で確かめてもよい'
    Note '管理画面のパソコンの一覧に「ネットワークから切り離し中」と出ること (1 分以内) も確かめる'
    Note 'プロキシ経由でしか外へ出られない環境では、切り離し中は管理サーバに届かない (知っている制限)'
}

'Dhcp' {
    if ((Get-Rec 'Isolate') -ne 1) { throw '先に -Phase Isolate を実行する' }
    # If the address lease runs out during a long isolation, the PC cannot come back even after release
    $v4 = @(Get-NetIPAddress -AddressFamily IPv4 -PrefixOrigin Dhcp -ErrorAction SilentlyContinue)
    if ($v4.Count -eq 0) {
        Note 'DHCP で取った IPv4 アドレスが無い (固定アドレスの仮想マシン)。DHCPv4 の確認は省いた'
    } else {
        $lease0 = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'DHCPEnabled = TRUE AND IPEnabled = TRUE' | ForEach-Object { $_.DHCPLeaseObtained })
        Start-Sleep -Seconds 2      # so that the renewal time is not in the same second as the previous one
        $out = @(Invoke-Native { ipconfig.exe /renew })
        $rc = $LASTEXITCODE
        $lease1 = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'DHCPEnabled = TRUE AND IPEnabled = TRUE' | ForEach-Object { $_.DHCPLeaseObtained })
        $renewed = (($lease1 | Sort-Object | Select-Object -Last 1) -gt ($lease0 | Sort-Object | Select-Object -Last 1))
        # The exit code is not 0 if there is just another adapter that is not connected. Judge by the renewal time
        Check 'ipconfig /renew でアドレスを取り直せる (DHCPv4)' $renewed "(取り直した時刻が進んだ: $renewed、ipconfig の終了コード $rc)"
        if ($rc -ne 0 -or -not $renewed) { foreach ($l in ($out | Where-Object { $_.Trim() } | Select-Object -Last 6)) { Note $l } }
    }
    $v6 = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -in 'RouterAdvertisement', 'Dhcp' })
    if ($v6.Count -gt 0) {
        $gw6 = @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($gw6.Count -gt 0) {
            # Isolation blocks ping (ICMPv6 echo), so it cannot be checked by reaching the router.
            # Delete the neighbor entry and see whether Windows could look it up again (whether the line comes back). No automatic verdict
            Remove-NetNeighbor -IPAddress $gw6[0].NextHop -Confirm:$false -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 35     # wait for the next router advertisement or for name resolution traffic
            $nb = @(Get-NetNeighbor -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $gw6[0].NextHop })
            if ($nb.Count -gt 0) { foreach ($x in $nb) { Note ("IPv6 のルータ: {0}  {1}  {2}" -f $x.IPAddress, $x.LinkLayerAddress, $x.State) } }
            else { Note "IPv6 のルータ ($($gw6[0].NextHop)) の行がまだ戻っていない" }
            Note '目で見ること: 上の行が Reachable / Stale / Delay / Probe なら近隣探索は通っている。Incomplete / Unreachable のまま数分続くなら通っていない'
        }
    } else { Note 'IPv6 の自動設定のアドレスが無いので、IPv6 の確認は省いた' }
    Assert-Isolated
}

'ServiceRestart' {
    if ((Get-Rec 'Isolate') -ne 1) { throw '先に -Phase Isolate を実行する' }
    try {
        sc.exe stop $agentSvc | Out-Null
        Check 'サービスが止まる' (Wait-Svc 'STOPPED' 30)
        Assert-Open 'サービスが止まっている間'
        Check '記録は残っている (Isolate = 1)' ((Get-Rec 'Isolate') -eq 1)
    } finally {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        sc.exe start $agentSvc | Out-Null
    }
    Check 'サービスが起きる' (Wait-Svc 'RUNNING' 30)
    Assert-Isolated
    Note "サービスの開始から確認が済むまで $([int]$sw.Elapsed.TotalSeconds) 秒"
}

'Crash' {
    if ((Get-Rec 'Isolate') -ne 1) { throw '先に -Phase Isolate を実行する' }
    Require-Running
    $q = (sc.exe queryex $agentSvc) -join "`n"
    if ($q -notmatch 'PID\s+:\s+(\d+)') { throw 'サービスのプロセスが分からない' }
    $svcPid = [int]$Matches[1]
    Stop-Process -Id $svcPid -Force
    Start-Sleep -Seconds 2
    Assert-Open 'サービスが落ちた直後'
    Say 'Windows がサービスを起こし直すのを待つ (設定は 60 秒後)…'
    $back = $false
    for ($i = 0; $i -lt 100 -and -not $back; $i++) { Start-Sleep -Seconds 1; $back = ((Get-SvcState $agentSvc) -eq 'RUNNING') }
    Check 'サービスが自動で起き直る' $back "($i 秒後)"
    if ($back) { Assert-Isolated }
}

'AfterReboot' {
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    Note "起動: $($boot.ToString('s'))  いま: $(Get-Date -Format s)"
    Check "サービス $agentSvc が動いている" (Wait-Svc 'RUNNING' 60)
    Assert-Isolated
    $l = Join-Path (Get-InstallDir) 'data\sheepdog.log'
    if (Test-Path $l) { Get-Content $l -Tail 400 | Select-String 'isolate:' | Select-Object -Last 6 | ForEach-Object { Note $_.Line } }
    Note '起動からサービスがフィルタを入れるまでの間は通信が開いている。上のログの時刻と起動の時刻の差がその長さ'
}

'Release' {
    Require-Running
    $code = Invoke-Agent @('isolate', 'off')
    Check 'sheepdog isolate off が終了コード 0' ($code -eq 0) "(終了コード $code)"
    Assert-Open '解除のあと'
    Check '記録: Isolate = 0' ((Get-Rec 'Isolate') -eq 0)
    Check '状態ファイル: isolated = 0' ((Get-StatusIsolated) -eq '0')
}

'OnWithoutService' {
    if ((Get-Rec 'Isolate') -eq 1) { throw '先に -Phase Release を実行する' }
    try {
        sc.exe stop $agentSvc | Out-Null
        Check 'サービスが止まる' (Wait-Svc 'STOPPED' 30)
        $code = Invoke-Agent @('isolate', 'on')
        Check 'サービスが止まっているときの isolate on は終了コード 2 で断る' ($code -eq 2) "(終了コード $code)"
        Check '記録は付かない' ((Get-Rec 'Isolate') -ne 1)
    } finally { sc.exe start $agentSvc | Out-Null }
    Check 'サービスが起きる' (Wait-Svc 'RUNNING' 30)
    Start-Sleep -Seconds 5
    Assert-Open 'サービスを起こしたあとも'
}

'OffWithoutService' {
    Require-Running
    $code = Invoke-Agent @('isolate', 'on')
    Check 'sheepdog isolate on が終了コード 0' ($code -eq 0) "(終了コード $code)"
    try {
        sc.exe stop $agentSvc | Out-Null
        Check 'サービスが止まる' (Wait-Svc 'STOPPED' 30)
        Assert-Open 'サービスが止まっている間'
        $code = Invoke-Agent @('isolate', 'off')
        Check 'サービスが止まっているときの isolate off は終了コード 0' ($code -eq 0) "(終了コード $code)"
        Check '記録: Isolate = 0' ((Get-Rec 'Isolate') -eq 0)
    } finally { sc.exe start $agentSvc | Out-Null }
    Check 'サービスが起きる' (Wait-Svc 'RUNNING' 30)
    Start-Sleep -Seconds 5
    Assert-Open 'サービスを起こしても切り離されない'
}

'UninstallIsolated' {
    Require-Running
    $code = Invoke-Agent @('isolate', 'on')
    Check 'sheepdog isolate on が終了コード 0' ($code -eq 0) "(終了コード $code)"
    Check "外 ($Control) には届かない (取り外す前)" (-not (Test-Outside))
    $exe = Join-Path (Get-InstallDir) 'sheepdog.exe'
    # -Wait would also wait for the cleanup child process that the uninstall leaves behind. Wait only for the main process
    $p = Start-Process -FilePath $exe -ArgumentList 'uninstall', '--quiet' -PassThru -WindowStyle Hidden
    $null = $p.Handle       # without reading this first, the exit code cannot be read later
    $done = $p.WaitForExit(180000)
    Check '取り外し (uninstall --quiet) が 3 分以内に終わり、終了コード 0' ($done -and $p.ExitCode -eq 0) "(終わった: $done、終了コード $(if ($done) { $p.ExitCode } else { '-' }))"
    Assert-Open '取り外したあと'
    Check "サービス $agentSvc が無い" ((Get-SvcState $agentSvc) -eq 'ABSENT') "($(Get-SvcState $agentSvc))"
}

}

if ((Get-Rec 'Isolate') -eq 1 -and ($script:ng -gt 0 -or $Phase -in 'Release', 'OnWithoutService', 'OffWithoutService', 'UninstallIsolated')) {
    Say '切り離しの記録が残っています (Isolate = 1)。続けずに元に戻すときは、管理者の PowerShell で:' 'Yellow'
    Say "  & '$env:ProgramFiles\sheepdog\sheepdog.exe' isolate off" 'Yellow'
    Say "それでも戻らないときは  sc.exe stop $agentSvc  (サービスが止まれば、フィルタは Windows が外す)" 'Yellow'
}
if ($script:ng -gt 0) { Say "NG が $($script:ng) 件あります。" 'Red'; exit 1 }
Say 'この Phase に NG はありません。' 'Green'
exit 0
