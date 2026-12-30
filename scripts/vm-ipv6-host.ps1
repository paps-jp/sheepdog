#requires -RunAsAdministrator
<#
  For the checks in a virtual machine, makes / removes a small IPv6 network on the development PC (the Hyper-V host),
  only between it and the virtual machines. Used together with scripts\vm-isolate-ipv6-test.ps1.

  ★ This script changes the network and firewall settings of the host (the development PC).
     A person runs it in an administrator PowerShell. It touches only the adapter of the Hyper-V virtual switch
     ("vEthernet (Default Switch)" by default), not the adapters connected to the LAN at home or in the office.

  What -Phase Up does (-Phase Down undoes all of it):
    1. Adds 2 IPv6 addresses for private use to the adapter of the virtual switch
         <prefix>::1  used as the management server (must be reachable during isolation)
         <prefix>::9  used as another host (must not be reachable during isolation)
    2. Sends router advertisements on that adapter (so that the virtual machine gets an address automatically).
       It does not advertise a default route, and does not turn on forwarding (the virtual machine can talk only to this PC)
       Only when listening fails, it restarts the Windows service in charge of portproxy (IP Helper)
    3. Passes connections to port <Port> of the 2 addresses on to 127.0.0.1:<Port> of this PC (the development server) (portproxy)
    4. Firewall: adds one rule that lets in TCP port <Port> from that adapter
       (IPv4 and IPv6, so that the virtual machine can reach the development server)

  The development server only has to run as usual on port <Port> of 127.0.0.1 or 0.0.0.0 (no need to restart it).

  Usage (administrator PowerShell):
    .\vm-ipv6-host.ps1 -Phase Up
    .\vm-ipv6-host.ps1 -Phase Show
    .\vm-ipv6-host.ps1 -Phase Down      always, when the checks are done
  The adapter of the virtual switch is made again when the PC restarts, so a restart also removes the addresses and the advertisements.
  The portproxy and firewall rules stay, so remove them with -Phase Down.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Up', 'Down', 'Show')]
    [string]$Phase,
    [string]$Alias = 'vEthernet (Default Switch)',
    [string]$Prefix = 'fd5d:5d5d:0:1',
    [int]$Port = 8099
)
$ErrorActionPreference = 'Stop'
$srv = "${Prefix}::1"
$ctl = "${Prefix}::9"
$net = "${Prefix}::/64"
$rule = 'sheepdog dev server (VM IPv6 test)'

$if = Get-NetAdapter -Name $Alias -ErrorAction SilentlyContinue
if (-not $if) { Write-Host "アダプタ「$Alias」が無い。Get-NetAdapter で名前を確かめ、-Alias で指定する" -ForegroundColor Red; exit 2 }
if ($if.InterfaceDescription -notmatch 'Hyper-V Virtual Ethernet') {
    Write-Host "「$Alias」は Hyper-V の仮想スイッチのアダプタではない ($($if.InterfaceDescription))。LAN のアダプタには使わない。実行しません。" -ForegroundColor Red
    exit 2
}

# Is the route <prefix>::/64 set to be included in the router advertisements
function Test-Published {
    [bool](Get-NetRoute -InterfaceAlias $Alias -DestinationPrefix $net -ErrorAction SilentlyContinue | Where-Object { "$($_.Publish)" -eq 'Yes' })
}
# Of the 2 addresses, the ones that are listening on port <Port>
function Get-Listening {
    @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq $srv -or $_.LocalAddress -eq $ctl })
}
function Test-Connect([string]$addr) {
    $c = New-Object Net.Sockets.TcpClient ([Net.Sockets.AddressFamily]::InterNetworkV6)
    try { $r = $c.BeginConnect($addr, $Port, $null, $null); [bool]($r.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) }
    catch { $false } finally { $c.Close() }
}

function Show-State {
    Write-Host "--- $Alias の IPv6 アドレス"
    Get-NetIPAddress -InterfaceAlias $Alias -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ("  {0}/{1} ({2})" -f $_.IPAddress, $_.PrefixLength, $_.PrefixOrigin) }
    $i = Get-NetIPInterface -InterfaceAlias $Alias -AddressFamily IPv6
    Write-Host "--- ルータ広告: $($i.Advertising) / 転送: $($i.Forwarding) / 既定の経路の広告: $($i.AdvertiseDefaultRoute) / 経路 $net を広告に載せる: $(Test-Published)"
    Write-Host '--- portproxy'
    netsh.exe interface portproxy show v6tov4 | Where-Object { $_.Trim() } | ForEach-Object { Write-Host "  $_" }
    $r = @(Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)
    Write-Host "--- ファイアウォールの規則「$rule」: $($r.Count) 件"
    $l = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    Write-Host ("--- {0} 番で待ち受けているもの: {1}" -f $Port, (($l | ForEach-Object { $_.LocalAddress }) -join ', '))
}

switch ($Phase) {
'Up' {
    foreach ($a in $srv, $ctl) {
        if (-not (Get-NetIPAddress -InterfaceAlias $Alias -IPAddress $a -ErrorAction SilentlyContinue)) {
            New-NetIPAddress -InterfaceAlias $Alias -IPAddress $a -PrefixLength 64 | Out-Null
        }
    }
    # A new address stays "tentative" until the duplicate check is done. While it is tentative, there is no route yet, and portproxy cannot
    # listen either (a listener that could not be made is not made again later). Wait until the address is usable before going on
    for ($n = 0; $n -lt 60; $n++) {
        $ready = @(Get-NetIPAddress -InterfaceAlias $Alias -AddressFamily IPv6 -ErrorAction SilentlyContinue |
            Where-Object { ($_.IPAddress -eq $srv -or $_.IPAddress -eq $ctl) -and $_.AddressState -eq 'Preferred' }).Count
        if ($ready -eq 2 -and (Get-NetRoute -InterfaceAlias $Alias -DestinationPrefix $net -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 250
    }
    Set-NetIPInterface -InterfaceAlias $Alias -AddressFamily IPv6 -Advertising Enabled
    # Include in the advertisements the on-link route that appears when an address is added
    Get-NetRoute -InterfaceAlias $Alias -DestinationPrefix $net -ErrorAction SilentlyContinue | Set-NetRoute -Publish Yes
    if (-not (Test-Published)) {
        netsh.exe interface ipv6 set route prefix=$net interface="$Alias" publish=yes | Out-Null
    }
    foreach ($a in $srv, $ctl) {
        # Add it again: even if the same line is already there, this makes portproxy create the listener again
        netsh.exe interface portproxy delete v6tov4 listenaddress=$a listenport=$Port 2>$null | Out-Null
        netsh.exe interface portproxy add v6tov4 listenaddress=$a listenport=$Port connectaddress=127.0.0.1 connectport=$Port | Out-Null
    }
    for ($n = 0; $n -lt 20 -and (Get-Listening).Count -lt 2; $n++) { Start-Sleep -Milliseconds 250 }
    if ((Get-Listening).Count -lt 2) {
        # If it still cannot listen, restart the service in charge of portproxy (IP Helper)
        Write-Host 'portproxy の待ち受けができていない。IP Helper (iphlpsvc) を起こし直す。' -ForegroundColor Yellow
        Restart-Service iphlpsvc -Force
        for ($n = 0; $n -lt 40 -and (Get-Listening).Count -lt 2; $n++) { Start-Sleep -Milliseconds 250 }
    }
    if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port `
            -InterfaceAlias $Alias -Profile Any | Out-Null
    }
    Show-State
    Write-Host ''
    $bad = 0
    foreach ($c in @(
            @{ What = "経路 $net が広告に載っている (仮想マシンが自動でアドレスを取れる)"; Ok = (Test-Published) },
            @{ What = "2 つのアドレスの $Port 番で待ち受けている (portproxy)"; Ok = ((Get-Listening).Count -eq 2) },
            @{ What = "この PC から http://[$srv]:$Port につながる (開発サーバまで届く)"; Ok = (Test-Connect $srv) })) {
        if ($c.Ok) { Write-Host "[OK] $($c.What)" -ForegroundColor Green } else { $bad++; Write-Host "[NG] $($c.What)" -ForegroundColor Red }
    }
    if ($bad) {
        Write-Host "用意ができていない (NG $bad 件)。開発サーバが $Port 番で動いているかを確かめ、もう一度 -Phase Up を実行する。" -ForegroundColor Red
        exit 1
    }
    Write-Host "できた。仮想マシンから見た管理サーバ: http://[$srv]:$Port  /  届かないべき相手: [$ctl]:$Port" -ForegroundColor Green
    Write-Host '確認が終わったら: .\vm-ipv6-host.ps1 -Phase Down' -ForegroundColor Yellow
}
'Down' {
    Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($a in $srv, $ctl) {
        netsh.exe interface portproxy delete v6tov4 listenaddress=$a listenport=$Port 2>$null | Out-Null
        Get-NetIPAddress -InterfaceAlias $Alias -IPAddress $a -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    }
    Set-NetIPInterface -InterfaceAlias $Alias -AddressFamily IPv6 -Advertising Disabled
    Show-State
    Write-Host '片付けた。' -ForegroundColor Green
}
'Show' { Show-State }
}
