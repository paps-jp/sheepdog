<#
  Checks, inside a virtual machine, that a PC with the release before this one updates itself to the signed release in dist\.

    .\scripts\vm-update-walk.ps1 -Credential $c      the whole check (about 10 minutes)
    .\scripts\vm-update-walk.ps1 -Prepare            only looks at the releases and makes the kit on this PC (installs nothing)

  1. The release before is installed and registered. "first" reaches only the PC that is marked for it.
  2. That PC fetches the new release, checks who signed it, and replaces itself: registration, driver and rules.
  3. Another PC (the same one, installed anew) gets the rules pack while it still has the release before, then the program.
  4. The rest of the rules (sheepdog-rules-<version>-registered.dll), where dist\ has it, reaches a registered PC by itself.
  5. The new release on a PC that is used without registering: it watches, sends nothing of what it finds, and asks for updates.

  Needs in dist\, all signed: sheepdog-setup-<version>.exe of this source and of an earlier version, and the rules pack.
  The management server also runs in the virtual machine (127.0.0.1); the real one is not asked anything.
  Windows in the virtual machine must reach the internet, to ask whether the certificate was revoked.
  A checkpoint is made first. At the end everything is removed again, and the checkpoint too when nothing is left over.
  Nothing is installed on this PC. If the target is not a virtual machine, it does nothing.
  Works in both Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [string]$VMName = 'SHEEPDOG-VM',
    [pscredential]$Credential,
    [int]$Port = 8119,
    [string]$From,                  # the earlier installer; as a rule the newest one in dist\
    [switch]$LocalOnly,             # only 5 of the list above (about 3 minutes)
    [switch]$Prepare
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root 'dist'
$Zip = Join-Path $Root 'build\wizard-kit.zip'
$Logs = Join-Path $Root 'build\vm-update-walk'
$There = 'C:\sheepdog-update'
$Task = 'sheepdog update test server'
$script:ng = 0
$script:passed = 0

function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Show($line) {
    if ($line -like '`[OK`]*') { $script:passed++; Say $line Green }
    elseif ($line -like '`[NG`]*') { $script:ng++; Say $line Red }
    else { Say $line }
}

# ------------------------------------------------------------------ the releases
if (-not $Prepare -and -not $Credential) { throw '-Credential が要ります (例: $c = Get-Credential sheepdog)。' }
if ((Get-Content -LiteralPath (Join-Path $Root 'src\sheepdog.h') -Raw) -notmatch '#define\s+SD_VERSION\s+"([0-9.]+)"') { throw 'SD_VERSION がありません。' }
$new = $Matches[1]
$rulesText = Join-Path $Dist "sheepdog-$new\rules\sheepdog.rules"
if (-not (Test-Path -LiteralPath $rulesText)) { throw "$rulesText がありません (make-release.ps1 -RequireSigned)。" }
$lines = [IO.File]::ReadAllLines($rulesText)
$rules = (@($lines | Where-Object { $_ -match '^\s*# rules-version:' })[0] -split ':')[1].Trim()
$count = @($lines | Where-Object { $_ -match '^\[rule\]' }).Count
$to = Join-Path $Dist "sheepdog-setup-$new.exe"
$pack = Join-Path $Dist "sheepdog-rules-$rules.dll"
if (-not $From) {
    $From = Get-ChildItem -LiteralPath $Dist -Filter 'sheepdog-setup-*.exe' | Where-Object { $_.Name -match '^sheepdog-setup-([0-9.]+)\.exe$' -and [version]$Matches[1] -lt [version]$new } |
        Sort-Object { [version]($_.BaseName -replace '^sheepdog-setup-') } | Select-Object -Last 1 -ExpandProperty FullName
    if (-not $From) { throw "$new より前の sheepdog-setup-<版>.exe が dist\ にありません (-From で場所を渡せます)。" }
}
$old = (Split-Path -Leaf $From) -replace '^sheepdog-setup-|\.exe$'
$more = Join-Path $Dist "sheepdog-rules-$rules-registered.dll"
$moreRules = ''; $moreCount = 0
if (Test-Path -LiteralPath $more) {
    $about = Get-Content -LiteralPath (Join-Path $Dist "sheepdog-rules-$rules-registered-unsigned.dll.json") -Raw | ConvertFrom-Json
    $moreRules = $about.version; $moreCount = [int]$about.rules
} else { $more = $null }
foreach ($f in @($From, $to, $pack, $more | Where-Object { $_ })) {
    if (-not (Test-Path -LiteralPath $f)) { throw "$f がありません。" }
    if ((Get-AuthenticodeSignature -LiteralPath $f).Status -ne 'Valid') { throw "$f の署名が有効ではありません。" }
}
Say "$old -> $new、定義データ $rules ($count 本)" Cyan
Say '一式を作る (20 秒ほど)' Cyan
& (Join-Path $PSScriptRoot 'vm-setup-wizard.ps1') -Prepare 6>$null 3>$null
if ($Prepare) { Say "一式: $Zip"; return }

# ------------------------------------------------------------------ in the virtual machine
$walk = {
    param($d, $port, $old, $new, $rules, $count, $moreRules, $moreCount, $localOnly)
    $ErrorActionPreference = 'Stop'
    $base = "http://127.0.0.1:$port"
    $pf = Join-Path $env:ProgramFiles 'sheepdog'
    $py = "$d\python\python.exe"
    function Check([string]$what, $ok, [string]$detail = '') { "[$(if ($ok) { 'OK' } else { 'NG' })] $what $detail".TrimEnd() }
    function Ask-Server([string[]]$a) {
        $ErrorActionPreference = 'Continue'
        $o = @(& $py @a 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 0) { throw "試験用のサーバで失敗しました ($($a[1])): $($o -join ' / ')" }
        $o[-1]
    }
    function Look { Ask-Server "$d\server\update.py", 'look', $base | ConvertFrom-Json }
    function Get-Pc { @((Look).pcs) | Select-Object -Last 1 }
    function Set-Rollout([string[]]$a) { $null = Ask-Server (@("$d\server\tools\rollout.py", '--dir', "$d\releases") + $a) }
    function Get-Log {
        $fs = New-Object IO.FileStream("$pf\data\sheepdog.log", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)).ReadToEnd() } finally { $fs.Dispose() }
    }
    # waits until the server knows the newest PC as described, and says what it knows then
    function Wait-Pc([scriptblock]$until, [int]$seconds) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        do { Start-Sleep 3; $pc = Get-Pc } until (($pc -and (& $until $pc)) -or $sw.Elapsed.TotalSeconds -gt $seconds)
        $script:waited = [int]$sw.Elapsed.TotalSeconds
        $pc
    }
    function Wait-Contact([int]$times) {
        for ($i = 0; $i -lt $times; $i++) { $seen = (Get-Pc).seen; $null = Wait-Pc { param($p) $p.seen -ne $seen } 150 }
    }
    function Install-Old($code) {
        $p = Start-Process "$d\old\sheepdog-setup-$old.exe" -ArgumentList '--quiet', '--server', $base, '--token', $code -PassThru
        if (-not $p.WaitForExit(240000)) { throw 'インストールが 4 分で終わりません。' }
        if ($p.ExitCode -ne 0) { throw "インストールの終了コードが $($p.ExitCode) です。" }
    }
    function Get-Running([string]$name) { (Get-CimInstance Win32_BaseService -Filter "Name='$name'").State -eq 'Running' }
    function Show-Pc($p) { "(版 $($p.version)、定義データ $($p.rules)、見張り $($p.sensor)$(if ($p.note) { "、更新の失敗 $($p.note)" }))" }

    if (-not $localOnly) {
    "== 1. 前の版 $old を入れて登録する"
    Set-Rollout 'installer', $new, 'first'
    Install-Old (Ask-Server "$d\server\update.py", 'start', $base)
    $was = Wait-Pc { param($p) $p.version -eq $old -and $p.sensor -eq 'kernel' } 150
    Check "$old が動いて、サーバに連絡している" ($was.version -eq $old -and $was.sensor -eq 'kernel') (Show-Pc $was)
    Wait-Contact 2
    $p = Get-Pc
    Check '「先に受け取る」の印がないパソコンには、first の版は届かない' ($p.version -eq $old -and (Get-Log) -notmatch 'update: starting the installer') (Show-Pc $p)

    "== 2. 印を付けて、自分で $new になるのを待つ (1 ～ 3 分)"
    $null = Ask-Server "$d\server\update.py", 'first', $base
    $p = Wait-Pc { param($p) $p.version -eq $new -and $p.sensor -eq 'kernel' -and $p.rules -eq $rules } 300
    Check "自分で $new になった" ($p.version -eq $new) "$(Show-Pc $p) $($script:waited) 秒"
    Check "   定義データも、中に入っている $rules になった" ($p.rules -eq $rules)
    Check '   カーネルの見張りが動いている' ($p.sensor -eq 'kernel' -and (Get-Running 'sheepdogsensor'))
    Check '   登録はそのまま (同じパソコンの 1 行だけ)' (@((Look).pcs).Count -eq 1 -and $p.id -eq $was.id)
    foreach ($f in 'sheepdog.exe', 'sheepdogw.exe') {
        $v = (Get-Item -LiteralPath "$pf\$f").VersionInfo.FileVersion; $sig = (Get-AuthenticodeSignature -LiteralPath "$pf\$f").Status
        Check "   $f が $new で、署名が有効" ($v -eq $new -and $sig -eq 'Valid') "($v、$sig)"
    }
    $ran = [datetime]::UtcNow
    foreach ($i in 1..3) {
        Wait-Contact 1
        $still = @(Get-ChildItem -LiteralPath "$pf\data\update" -Filter 'sheepdog-setup-*' -ErrorAction SilentlyContinue)
        $who = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like "$pf\data\update\*" -or $_.CommandLine -like '*sheepdog-setup*' } | ForEach-Object { "$($_.Name) ($($_.ProcessId))" })
        "   連絡 $i 回目 ($([int]([datetime]::UtcNow - $ran).TotalSeconds) 秒): 受け取ったファイル $($still.Count) 個、動いているインストーラー $(if ($who) { $who -join ', ' } else { 'なし' })"
    }
    # what was fetched is thrown away in the first contacts after it
    $log = Get-Log
    Check '   入れ替えは 1 回だけで、終わったと分かっている' ([regex]::Matches($log, 'update: starting the installer').Count -eq 1 -and $log -match "update: this is version $([regex]::Escape($new)) now")
    Check "   決まりを $count 本とも読めている" ($log -match "loaded $count rules from")
    $rest = @(Get-ChildItem -LiteralPath "$pf\data\update" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    if ($rest.Count) {              # who holds it, and does it go later?
        foreach ($q in $rest) { try { [IO.File]::Open("$pf\data\update\$q", 'Open', 'ReadWrite', 'None').Close(); "   $q は、だれも使っていない" } catch { "   $q は使用中: $($_.Exception.InnerException.Message)" } }
        "   更新の記録: $(($log -split "`n" | Where-Object { $_ -match 'update:|service starting|service stop' }) -join ' / ')"
    }
    Check '   受け取ったファイルが残っていない' ($rest.Count -eq 0) ($rest -join ', ')
    $p = Get-Pc
    Check '   更新の失敗が残っていない' (-not $p.note -and (Get-Running 'sheepdog')) (Show-Pc $p)
    $told = @((Look).alerts)
    "   ここまでに届いた検出: $($told.Count) 件 $(($told | ForEach-Object { $_.rule } | Select-Object -Unique) -join ', ')"
    $null = Start-Process "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-w', 'hidden', '-enc', 'ZQBjAGgAbwAgAGgAaQA=' -PassThru
    $sw = [Diagnostics.Stopwatch]::StartNew(); $seen = $false
    while (-not $seen -and $sw.Elapsed.TotalSeconds -lt 60) { Start-Sleep 2; $seen = [bool](@((Look).alerts) | Where-Object { $_.rule -eq 'ps_encoded_hidden' }) }
    Check '   新しい版でも、検出がサーバに届く (echo hi だけの無害な命令)' $seen

    "== 3. $old に入れ直し、定義データだけを先に配る (all)"
    Set-Rollout 'installer', 'stop'
    Set-Rollout 'rules', $rules, 'all'
    $null = Ask-Server "$d\server\update.py", 'later', $base
    $u = Start-Process "$pf\sheepdogw.exe" -ArgumentList 'uninstall', '--quiet' -PassThru
    if (-not $u.WaitForExit(120000)) { throw '取り外しが 2 分で終わりません。' }
    for ($i = 0; $i -lt 15 -and (Test-Path -LiteralPath $pf); $i++) { Start-Sleep 2 }
    if (Test-Path -LiteralPath $pf) { throw '取り外したあとに、フォルダが残っています。' }
    Install-Old (Ask-Server "$d\server\update.py", 'code', $base)
    $same = [bool](Select-String -LiteralPath "$pf\rules\sheepdog.rules" -SimpleMatch "# rules-version: $rules" -Quiet) -and (Get-Log) -notmatch 'update: rules'
    $p = Wait-Pc { param($p) $p.version -eq $old -and $p.rules -eq $rules } 240
    Check "印のない $old が、定義データ $rules を受け取った" ($p.version -eq $old -and $p.rules -eq $rules -and -not $p.note -and -not $p.first) "$(Show-Pc $p) $($script:waited) 秒"
    $m = [regex]::Match((Get-Log), "update: rules $([regex]::Escape($rules)) are in place \((\d+) rules\)")
    $n = [int]"0$($m.Groups[1].Value)"
    if ($same) { "   ($old には同じ定義データ $rules がもう入っているので、入れ替えは起きない)" }
    else { Check '   前の版が読めない決まりだけを外して、ほかは使っている' ($n -gt $count - 50 -and (Get-Running 'sheepdog')) "($count 本のうち $n 本)" }

    "== 4. 続けて $new を配る (all)"
    Set-Rollout 'installer', $new, 'all'
    $p = Wait-Pc { param($p) $p.version -eq $new -and $p.sensor -eq 'kernel' } 300
    Check "印がなくても $new になった" ($p.version -eq $new -and $p.sensor -eq 'kernel' -and -not $p.note) "$(Show-Pc $p) $($script:waited) 秒"
    Check "   定義データは同じ版のまま、$count 本とも読めるようになった" ($p.rules -eq $rules -and (Get-Log) -match "loaded $count rules from")

    if ($moreRules) {
        "== 5. 登録したパソコンに、残りの定義データ $moreRules が届く"
        Get-ChildItem -LiteralPath "$d\more" | Move-Item -Destination "$d\releases"
        $p = Wait-Pc { param($p) $p.rules -eq $moreRules } 300
        Check "定義データが $moreRules になった" ($p.rules -eq $moreRules -and $p.version -eq $new -and -not $p.note) "$(Show-Pc $p) $($script:waited) 秒"
        Check "   $moreCount 本とも読めている" ((Get-Log) -match "update: rules $([regex]::Escape($moreRules)) are in place \($moreCount rules\)" -and (Get-Running 'sheepdog'))
        Wait-Contact 3
        $p = Get-Pc
        Check '   そのまま変わらない (元の版との間を行き来しない)' ($p.rules -eq $moreRules -and -not $p.note -and [regex]::Matches((Get-Log), "update: rules $([regex]::Escape($moreRules)) are in place").Count -eq 1) (Show-Pc $p)
    }
    }

    "== 6. $new を入れて、登録しないで使う"
    if ($localOnly) { $null = Ask-Server "$d\server\update.py", 'start', $base; Set-Rollout 'rules', $rules, 'all'; Get-ChildItem -LiteralPath "$d\more" | Move-Item -Destination "$d\releases" }
    if (Test-Path -LiteralPath $pf) {
        $u = Start-Process "$pf\sheepdogw.exe" -ArgumentList 'uninstall', '--quiet' -PassThru
        if (-not $u.WaitForExit(120000)) { throw '取り外しが 2 分で終わりません。' }
        for ($i = 0; $i -lt 15 -and (Test-Path -LiteralPath $pf); $i++) { Start-Sleep 2 }
        if (Test-Path -LiteralPath $pf) { throw '取り外したあとに、フォルダが残っています。' }
    }
    $before = Look
    $asked = @(Get-Content -LiteralPath "$d\server\server.log").Count
    $p = Start-Process "$d\releases\sheepdog-setup-$new.exe" -ArgumentList '--quiet', '--server', $base, '--token', 'local' -PassThru
    if (-not $p.WaitForExit(240000)) { throw 'インストールが 4 分で終わりません。' }
    Check "$new が、登録なしで入った" ($p.ExitCode -eq 0) "(終了コード $($p.ExitCode))"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    do { Start-Sleep 2; $st = Get-Content -LiteralPath "$pf\status.json" -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json } until (($st.sensor -eq 'kernel' -and "$($st.local)" -eq '1') -or $sw.Elapsed.TotalSeconds -gt 90)
    Check '   カーネルの見張りが動いて、「登録しないで使う」になっている' ($st.sensor -eq 'kernel' -and "$($st.local)" -eq '1' -and (Get-Running 'sheepdog') -and (Get-Running 'sheepdogsensor')) "(見張り $($st.sensor)、local $($st.local))"
    Check "   中に入っている決まりを $count 本とも読めている" ((Get-Log) -match "loaded $count rules from")
    $null = Start-Process "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-w', 'hidden', '-enc', 'ZQBjAGgAbwAgAGgAaQA=' -PassThru
    $sw = [Diagnostics.Stopwatch]::StartNew(); $seen = $false; $calls = @()
    while ((-not $seen -or -not $calls.Count) -and $sw.Elapsed.TotalSeconds -lt 120) {
        Start-Sleep 3
        foreach ($f in Get-ChildItem -LiteralPath "$pf\data" -File -Filter '*alert*') {
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
            try { if ((New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)).ReadToEnd() -match 'ps_encoded_hidden') { $seen = $true } } finally { $fs.Dispose() }
        }
        $calls = @(Get-Content -LiteralPath "$d\server\server.log" | Select-Object -Skip $asked | Select-String -Pattern '"[A-Z]+ /api/[^ ?"]+' | ForEach-Object { $_.Matches[0].Value.Trim('"') })
    }
    Check '   検出が、このパソコンの記録に残る' $seen
    Start-Sleep 20                  # time enough for a detection to be sent, if it were
    $calls = @(Get-Content -LiteralPath "$d\server\server.log" | Select-Object -Skip $asked | Select-String -Pattern '"[A-Z]+ /api/[^ ?"]+' | ForEach-Object { $_.Matches[0].Value.Trim('"') } | Select-Object -Unique)
    Check '   サーバへは、更新の問い合わせだけが届いた' ($calls.Count -eq 1 -and $calls[0] -eq 'POST /api/v1/updates') "($($calls -join ', '))"
    $after = Look
    Check '   検出もパソコンの登録も、サーバに増えていない' (@($after.alerts).Count -eq @($before.alerts).Count -and @($after.pcs).Count -eq @($before.pcs).Count) "(検出 $(@($after.alerts).Count) 件、パソコン $(@($after.pcs).Count) 台)"
    Check "   登録した PC 向けの定義データは届かない ($rules のまま)" ((Get-Log) -notmatch 'update: rules .* are in place')

    $bad = @(Select-String -LiteralPath "$d\server\server.log" -Pattern '" 5\d\d |Traceback' | Select-Object -First 3 | ForEach-Object { $_.Line })
    Check '試験用のサーバにエラーがない' ($bad.Count -eq 0) ($bad -join ' / ')
}

# takes away what this script put there, and says what is left
$clean = {
    param($d, $task)
    $ErrorActionPreference = 'Continue'
    $pf = Join-Path $env:ProgramFiles 'sheepdog'
    if (Test-Path -LiteralPath "$pf\sheepdogw.exe") {
        $u = Start-Process "$pf\sheepdogw.exe" -ArgumentList 'uninstall', '--quiet' -PassThru
        if (-not $u.WaitForExit(120000)) { '取り外しが 2 分で終わりません。' } elseif ($u.ExitCode -ne 0) { "取り外しの終了コード $($u.ExitCode)" }
    }
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq "$d\python\python.exe" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep 2
        Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        $left = @(foreach ($n in 'sheepdog', 'sheepdogsensor') { if (Get-CimInstance Win32_BaseService -Filter "Name='$n'") { "サービス $n" } })
        $left += @(foreach ($q in $pf, "$env:ProgramData\sheepdog", $d) { if (Test-Path -LiteralPath $q) { $q } })
        if (-not $left.Count) { break }
    }
    $left | ForEach-Object { "残っているもの: $_" }
}

# ------------------------------------------------------------------ from here
$s = New-PSSession -VMName $VMName -Credential $Credential
$mark = $null
try {
    $model = Invoke-Command -Session $s { (Get-CimInstance Win32_ComputerSystem).Model }
    if ($model -ne 'Virtual Machine') { throw "相手が仮想マシンではありません ($model)。何もしていません。" }
    $found = @(Invoke-Command -Session $s -ArgumentList $There, $Port -ScriptBlock {
        param($d, $port)
        foreach ($n in 'sheepdog', 'sheepdogsensor') { if (Get-CimInstance Win32_BaseService -Filter "Name='$n'") { "サービス $n" } }
        foreach ($p in "$env:ProgramFiles\sheepdog", "$env:ProgramData\sheepdog", $d) { if (Test-Path -LiteralPath $p) { $p } }
        if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { "ポート $port を使っているプログラム (-Port で別の番号にできます)" }
    })
    if ($found.Count) {
        Say '仮想マシンに、前の sheepdog か、別の確認の残りがあります。何もしていません。' Yellow
        $found | ForEach-Object { Say "  $_" Yellow }
        exit 1
    }

    $name = 'before-vm-update-walk ' + (Get-Date -Format 'yyyy-MM-dd HHmmss')
    Say "チェックポイントを作る: $name" Cyan
    Checkpoint-VM -Name $VMName -SnapshotName $name
    $mark = $name
    Remove-PSSession $s                 # after a checkpoint the connection has to be made again
    $s = New-PSSession -VMName $VMName -Credential $Credential

    Say '仮想マシンへ届ける (1 分ほど)' Cyan
    Invoke-Command -Session $s -ArgumentList $There { param($d) $null = New-Item -ItemType Directory -Force $d, "$d\old", "$d\more", "$d\releases" }
    Copy-Item -LiteralPath $Zip -Destination "$There\kit.zip" -ToSession $s
    Copy-Item -LiteralPath $From -Destination "$There\old\sheepdog-setup-$old.exe" -ToSession $s
    Copy-Item -LiteralPath $to, $pack -Destination "$There\releases" -ToSession $s
    if ($more) { Copy-Item -LiteralPath $more -Destination "$There\more" -ToSession $s }
    Invoke-Command -Session $s -ArgumentList $There {
        param($d)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory("$d\kit.zip", $d)
        Remove-Item -LiteralPath "$d\kit.zip"
        $null = New-Item -ItemType Directory -Force "$d\server\tools"
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vm-update-walk.py') -Destination "$There\server\update.py" -ToSession $s
    Copy-Item -LiteralPath (Join-Path $Root 'server\tools\rollout.py') -Destination "$There\server\tools\rollout.py" -ToSession $s
    $up = Invoke-Command -Session $s -ArgumentList $There, $Task, $Port -ScriptBlock {
        param($d, $task, $port)
        $a = New-ScheduledTaskAction -Execute "$d\python\python.exe" -Argument "`"$d\server\update.py`" serve $port" -WorkingDirectory "$d\server"
        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
        $null = Register-ScheduledTask -TaskName $task -Action $a -Settings $set -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force
        Start-ScheduledTask -TaskName $task
        for ($i = 0; $i -lt 40; $i++) {
            Start-Sleep -Milliseconds 750
            try { if ((Invoke-WebRequest "http://127.0.0.1:$port/signup" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200) { return $true } } catch { }
        }
        $false
    }
    if (-not $up) { throw '仮想マシンの中で、試験用のサーバが起きませんでした。' }
    Invoke-Command -Session $s -ArgumentList $There, $Port, $old, $new, $rules, $count, $moreRules, $moreCount, $LocalOnly.IsPresent -ScriptBlock $walk | ForEach-Object { Show $_ }
} catch {
    $script:ng++
    Say "[NG] 途中で止まりました: $($_.Exception.Message)" Red
} finally {
    if ($mark) {
        try {
            if ($script:ng) {           # what happened there, before it is taken away
                $null = New-Item -ItemType Directory -Force $Logs
                foreach ($f in "$There\server\server.log", 'C:\Program Files\sheepdog\data\sheepdog.log', 'C:\Program Files\sheepdog\status.json') {
                    try { Copy-Item -FromSession $s -LiteralPath $f -Destination $Logs -Force } catch { }
                }
                Say "記録: $Logs" Yellow
            }
            Say '== 片付け' Cyan
            $left = @(Invoke-Command -Session $s -ArgumentList $There, $Task -ScriptBlock $clean)
            $left | ForEach-Object { Say "  $_" Yellow }
            if ($left.Count) { Say "チェックポイント「$mark」は残してあります。戻せば、始める前と同じになります。" Yellow }
            else { Get-VMSnapshot -VMName $VMName -Name $mark | Remove-VMSnapshot; Say '仮想マシンは、始める前の状態です。' }
        } catch { Say "片付けの途中で止まりました ($($_.Exception.Message))。チェックポイント「$mark」に戻してください。" Yellow }
    }
    if ($s) { Remove-PSSession $s }
}
if ($script:ng) { Say "不合格 $($script:ng) 件 (合格 $($script:passed) 件)" Red; exit 1 }
Say "ALL $($script:passed) UPDATE CHECKS PASSED (in the VM)" Green
exit 0          # (else the caller sees what the last program on the way answered)
