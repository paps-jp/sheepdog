#requires -RunAsAdministrator
<#
  Checks isolation on a network where IPv6 works. Adds to scripts\vm-isolate-test.ps1 (which is mainly IPv4).

  ★ Run only inside a virtual machine for testing. This script really isolates the PC it runs on from the network,
     and restarts the network adapter once. It refuses to run on a PC that is not a virtual machine.

  Before you start:
    - scripts\vm-ipv6-host.ps1 -Phase Up has been run on the host (the development PC)
    - sheepdog is installed in this virtual machine and registered to the management server by its IPv6 address
        sheepdog.exe setup --quiet --allow-http --server http://[<prefix>::1]:8099 --token <registration code>

  What it checks:
    Before isolation   There is an automatically configured IPv6 address. Both the management server and another host are reachable over IPv6
    During isolation   The other host is not reachable over IPv6 (connections from before stop too). The management server is reachable
                       over IPv6, and the agent keeps reporting (heartbeat). Neighbor discovery gets through. Even after the adapter
                       is restarted, it gets an address again from the router advertisements, and the isolation stays
    After release      The other host is reachable again. No filters are left

  Usage (administrator PowerShell, on the screen of the virtual machine or with PowerShell Direct, not over Remote Desktop):
    .\vm-isolate-ipv6-test.ps1 -Server6 '[fd5d:5d5d:0:1::1]:8099' -Control6 '[fd5d:5d5d:0:1::9]:8099'
  The results are appended to vm-isolate-ipv6-test.log in the same folder. If there is any NG, the exit code is 1.
  If it stops halfway and the PC stays isolated:  & 'C:\Program Files\sheepdog\sheepdog.exe' isolate off
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server6,
    [Parameter(Mandatory = $true)][string]$Control6,
    [int]$HeartbeatWaitSec = 150,
    [string]$ThisIsATestMachine
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$agentSvc = 'sheepdog'
$regKey = 'HKLM:\SOFTWARE\sheepdog'
$log = Join-Path $here 'vm-isolate-ipv6-test.log'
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
    Write-Host "テスト専用の実機で動かすときだけ: -ThisIsATestMachine $env:COMPUTERNAME" -ForegroundColor Yellow
    exit 2
}
for ($d = $here; $d; $d = Split-Path -Parent $d) {
    if (Test-Path -LiteralPath (Join-Path $d '.git')) {
        Write-Host "リポジトリ ($d) の中から実行しようとしています (開発用の PC のようです)。実行しません。" -ForegroundColor Red
        exit 2
    }
}
if ($env:SESSIONNAME -like 'RDP-*') {
    Write-Host 'リモートデスクトップで入っています。切り離すと、この接続が切れます。仮想マシンの画面から実行してください。' -ForegroundColor Red
    exit 2
}
Say "===== $(Get-Date -Format s)  IPv6 の切り離し  PC=$env:COMPUTERNAME ($($cs.Model)) =====" 'Cyan'

# ---- Tools ---------------------------------------------------------------
function Split-HostPort6([string]$hp) {
    if ($hp -notmatch '^\[(?<h>[0-9A-Fa-f:]+)\]:(?<p>\d+)$') { throw "[IPv6 アドレス]:ポート の形で指定する: $hp" }
    @{ Addr = [Net.IPAddress]::Parse($Matches.h); Port = [int]$Matches.p }
}
function Test-Tcp6([Net.IPAddress]$addr, [int]$p, [int]$ms = 5000) {
    $c = New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6)
    try { $t = $c.ConnectAsync($addr, $p); return ($t.Wait($ms) -and $c.Connected) } catch { return $false } finally { $c.Close() }
}
function Test-Loopback6 {
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::IPv6Loopback, 0)
    $l.Start()
    try { return (Test-Tcp6 ([Net.IPAddress]::IPv6Loopback) ([int]$l.LocalEndpoint.Port) 3000) } finally { $l.Stop() }
}
function Invoke-Native([scriptblock]$block) { $ErrorActionPreference = 'Continue'; & $block 2>&1 | ForEach-Object { "$_" } }
function Invoke-Agent([string[]]$agentArgs) {
    $exe = Join-Path $env:ProgramFiles 'sheepdog\sheepdog.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw "sheepdog が導入されていない: $exe" }
    $out = @(Invoke-Native { & $exe @agentArgs })
    $code = $LASTEXITCODE
    foreach ($l in $out) { Note $l }
    $code
}
function Get-SvcState([string]$name) {
    $q = (sc.exe query $name) -join "`n"
    if ($q -match 'STATE\s+:\s+\d+\s+(\w+)') { $Matches[1] } else { 'ABSENT' }
}
function Get-FilterCount {
    $f = Join-Path $env:TEMP 'sd-wfp-filters.xml'
    $null = Invoke-Native { netsh.exe wfp show filters file="$f" }
    if (-not (Test-Path $f)) { return -1 }
    $n = ([regex]::Matches((Get-Content $f -Raw), 'sheepdog isolate</name>')).Count
    Remove-Item $f -Force -ErrorAction SilentlyContinue
    $n
}
function Get-Rec([string]$name) { $p = Get-ItemProperty -Path $regKey -ErrorAction SilentlyContinue; if ($p) { $p.$name } }
function Get-Status([string]$name) {
    $f = Join-Path $env:ProgramFiles 'sheepdog\status.json'
    try { ([IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) | ConvertFrom-Json).$name } catch { $null }
}
function Get-Ra6 {
    @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -eq 'RouterAdvertisement' -and $_.AddressState -eq 'Preferred' })
}
function Wait-Until([scriptblock]$cond, [int]$sec) {
    for ($i = 0; $i -lt $sec * 2; $i++) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 500 }
    $false
}

$srv = Split-HostPort6 $Server6
$ctl = Split-HostPort6 $Control6
$released = $false
try {
    # ---- Before isolation ------------------------------------------------
    Say '--- 切り離す前' 'Cyan'
    Check "サービス $agentSvc が動いている" ((Get-SvcState $agentSvc) -eq 'RUNNING') "($(Get-SvcState $agentSvc))"
    $url = Get-Rec 'ServerUrl'
    Check '管理サーバを IPv6 のアドレスで登録してある' ($url -and $url -like "*[[]$($srv.Addr)[]]*") "($url)"
    $ra = Get-Ra6
    Check 'ルータ広告で取った IPv6 アドレスがある' ($ra.Count -gt 0) "($(($ra | ForEach-Object { $_.IPAddress }) -join ', '))"
    Check "管理サーバ ($Server6) に IPv6 で届く" (Test-Tcp6 $srv.Addr $srv.Port)
    Check "ほかの相手 ($Control6) に IPv6 で届く" (Test-Tcp6 $ctl.Addr $ctl.Port)
    Check '始める前は切り離されていない' ((Get-FilterCount) -eq 0 -and (Get-Rec 'Isolate') -ne 1)
    if ($script:ng) { throw '前提がそろっていない。切り離さずに終わる' }
    $old = New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6)
    $oldOk = $false
    try { $oldOk = $old.ConnectAsync($ctl.Addr, $ctl.Port).Wait(5000) -and $old.Connected } catch { }
    $ok0 = [int64](Get-Status 'server_ok')

    # ---- Isolate ---------------------------------------------------------
    Say '--- 切り離す' 'Cyan'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $code = Invoke-Agent @('isolate', 'on')
    Check 'sheepdog isolate on が終了コード 0' ($code -eq 0) "(終了コード $code、$([int]$sw.Elapsed.TotalMilliseconds) ms)"
    Check "ほかの相手 ($Control6) には IPv6 で届かない" (Wait-Until { -not (Test-Tcp6 $ctl.Addr $ctl.Port 2000) } 10)
    if ($oldOk) {
        $alive = $false
        try {
            $st = $old.GetStream(); $st.ReadTimeout = 5000
            $req = [Text.Encoding]::ASCII.GetBytes("GET /login HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n")
            $st.Write($req, 0, $req.Length)
            $buf = New-Object byte[] 256
            $alive = ($st.Read($buf, 0, 256) -gt 0)
        } catch { $alive = $false }
        Check '切り離す前から繋がっていた IPv6 の接続も止まる' (-not $alive)
    } else { Note '切り離す前の接続を作れなかったので、既存の接続が止まるかは確かめていない' }
    $old.Close()
    Check "管理サーバ ($Server6) には IPv6 で届く" (Test-Tcp6 $srv.Addr $srv.Port 8000)
    Check 'ループバック (::1) に届く' (Test-Loopback6)
    $n = Get-FilterCount
    Check 'WFP に sheepdog のフィルタが入っている' ($n -ge 17) "($n 本。全ブロック 4 + 許可 12 + 管理サーバの分)"
    Check '記録: Isolate = 1、IsolateApplied = 1' ((Get-Rec 'Isolate') -eq 1 -and (Get-Rec 'IsolateApplied') -eq 1)
    Check '状態ファイル: isolated = 1' ((Get-Status 'isolated') -eq '1')

    # Neighbor discovery: even after the entry for the management server is deleted, it is looked up again and reachable
    Remove-NetNeighbor -IPAddress "$($srv.Addr)" -Confirm:$false -ErrorAction SilentlyContinue
    Check '近隣の覚えを消したあとも、管理サーバに IPv6 で届く (近隣探索が通る)' (Test-Tcp6 $srv.Addr $srv.Port 8000)
    foreach ($x in @(Get-NetNeighbor -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq "$($srv.Addr)" })) {
        Note ("近隣の覚え: {0}  {1}  {2}" -f $x.IPAddress, $x.LinkLayerAddress, $x.State)
    }

    # Heartbeat: during isolation, the agent keeps talking to the management server over IPv6
    Note "エージェントの連絡が進むのを待つ (長くて $HeartbeatWaitSec 秒)"
    $sw.Restart()
    $moved = Wait-Until { [int64](Get-Status 'server_ok') -gt $ok0 } $HeartbeatWaitSec
    Check '切り離し中も、エージェントが管理サーバと話せている (server_ok が進む)' $moved "($([int]$sw.Elapsed.TotalSeconds) 秒で進んだ: $ok0 → $(Get-Status 'server_ok'))"

    # Restart the adapter: do router solicitations and advertisements, and the duplicate address check, get through during isolation
    Say '--- 切り離したまま、ネットワークのアダプタを入れ直す' 'Cyan'
    $nic = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up')
    if ($nic.Count -eq 0) { $nic = @(Get-NetAdapter | Where-Object Status -eq 'Up') }
    foreach ($a in $nic) { Note "入れ直す: $($a.Name)"; Restart-NetAdapter -Name $a.Name -Confirm:$false }
    $back = Wait-Until { (Get-Ra6).Count -gt 0 } 90
    Check '入れ直したあと、ルータ広告で IPv6 アドレスを取り直せる' $back "($(((Get-Ra6) | ForEach-Object { $_.IPAddress }) -join ', '))"
    $v4 = Wait-Until { @(Get-NetIPAddress -AddressFamily IPv4 -PrefixOrigin Dhcp -ErrorAction SilentlyContinue | Where-Object AddressState -eq 'Preferred').Count -gt 0 } 60
    Note "DHCPv4 のアドレス: $(if ($v4) { '取り直せた' } else { '戻っていない (IPv4 の DHCP が無いネットワークなら、これでよい)' })"
    Check '入れ直したあとも、管理サーバに IPv6 で届く' (Wait-Until { Test-Tcp6 $srv.Addr $srv.Port 3000 } 30)
    Check '入れ直したあとも、ほかの相手には IPv6 で届かない' (-not (Test-Tcp6 $ctl.Addr $ctl.Port 3000))
    $n = Get-FilterCount
    Check '入れ直したあとも、フィルタが入っている' ($n -ge 17) "($n 本)"

    # ---- Release ---------------------------------------------------------
    Say '--- 解く' 'Cyan'
    $code = Invoke-Agent @('isolate', 'off')
    $released = $true
    Check 'sheepdog isolate off が終了コード 0' ($code -eq 0) "(終了コード $code)"
    Check "ほかの相手 ($Control6) にまた IPv6 で届く" (Wait-Until { Test-Tcp6 $ctl.Addr $ctl.Port 2000 } 15)
    $n = Get-FilterCount
    Check 'WFP に sheepdog のフィルタが無い' ($n -eq 0) "($n 本)"
    Check '記録: Isolate が 1 でない' ((Get-Rec 'Isolate') -ne 1)
}
catch {
    $script:ng++
    Say "[NG] 途中で止まった: $($_.Exception.Message)" 'Red'
}
finally {
    # Do not end while still isolated
    if (-not $released -and ((Get-Rec 'Isolate') -eq 1 -or (Get-FilterCount) -gt 0)) {
        Say '切り離したままなので、解く' 'Yellow'
        try { $null = Invoke-Agent @('isolate', 'off') } catch { Say "     解けなかった: $($_.Exception.Message)。手で: sheepdog.exe isolate off、だめなら sc.exe stop sheepdog" 'Red' }
    }
}
if ($script:ng) { Say "終わり (NG $($script:ng) 件)。" 'Red'; exit 1 }
Say '終わり (NG なし)。' 'Green'
exit 0
