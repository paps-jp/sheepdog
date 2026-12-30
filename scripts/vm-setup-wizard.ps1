<#
  Installs for real with the setup window inside a virtual machine, to check it (choose how to use it -> agreement -> confirm -> register in the browser -> done).

    .\scripts\vm-setup-wizard.ps1 -Prepare               only makes the kit on this PC (uses the exe files in build\; installs nothing)
    .\scripts\vm-setup-wizard.ps1 -Credential $c         sends it to the virtual machine. sheepdog-setup.exe appears on the desktop
    .\scripts\vm-setup-wizard.ps1 -Credential $c -Check  after installing, looks at the results in the virtual machine (only looks)

  The management server also runs inside the virtual machine (127.0.0.1:8099, a test database). The firewall of
  this PC is not opened, and other devices cannot see it. A checkpoint is made before sending,
  so going back to it at the end returns the virtual machine to how it was.
  Nothing is installed on this PC. If the target is not a virtual machine, it does nothing.
  Works in both Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [string]$VMName = 'SHEEPDOG-VM',
    [pscredential]$Credential,
    [switch]$Prepare,
    [switch]$Check
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Kit = Join-Path $Root 'build\wizard-kit'
$Zip = Join-Path $Root 'build\wizard-kit.zip'
$There = 'C:\sheepdog-wizard'
$Task = 'sheepdog wizard test server'

function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }

function New-Kit {
    $py = (& python -c 'import sys; print(sys.prefix)').Trim()
    if ($LASTEXITCODE -ne 0) { throw 'python がありません。' }
    if (Test-Path -LiteralPath $Kit) { Remove-Item -LiteralPath $Kit -Recurse -Force }
    $null = New-Item -ItemType Directory -Force "$Kit\python\Lib\site-packages", "$Kit\server", "$Kit\out"

    Say '== 配布物 (署名なし。サーバは仮想マシン自身)' Cyan
    & (Join-Path $PSScriptRoot 'make-release.ps1') -NoBuild -Server 'http://127.0.0.1:8099' -OutDir "$Kit\out" | Out-Null
    $exe = @(Get-ChildItem "$Kit\out" -Filter 'sheepdog-setup-*.exe')
    if ($exe.Count -ne 1) { throw "セットアップの exe が 1 つではありません ($($exe.Count))。" }
    Move-Item -LiteralPath $exe[0].FullName -Destination "$Kit\sheepdog-setup.exe"
    Remove-Item -LiteralPath "$Kit\out" -Recurse -Force

    Say '== 試験用の管理サーバ' Cyan
    Copy-Item "$py\python.exe", "$py\python3*.dll", "$py\vcruntime*.dll" "$Kit\python"
    Copy-Item "$py\DLLs" "$Kit\python\DLLs" -Recurse
    & robocopy.exe "$py\Lib" "$Kit\python\Lib" /E /NFL /NDL /NJH /NJS /NP /XD site-packages test tests idlelib tkinter turtledemo ensurepip __pycache__ | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'python を写せませんでした。' }
    # Only the server's requirements.txt and what those packages need
    $list = "$Kit\files.py"
    [IO.File]::WriteAllText($list, @"
import importlib.metadata as m, re, shutil, sys
from pathlib import Path
out, seen = Path(sys.argv[2]), set()
def add(n):
    n = re.sub(r'[-_.]+', '-', n).lower()
    if n in seen: return
    seen.add(n)
    try: d = m.distribution(n)
    except m.PackageNotFoundError: return
    base = Path(d.locate_file(''))
    for f in d.files or []:
        if '..' in f.parts or f.suffix == '.pyc': continue
        a, b = base / f, out / f
        if a.is_file(): b.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(a, b)
    for r in d.requires or []:
        if 'extra ==' not in r: add(re.match(r'[A-Za-z0-9._-]+', r)[0])
for line in open(sys.argv[1], encoding='utf-8'):
    line = line.split('#')[0].strip()
    if line: add(re.match(r'[A-Za-z0-9._-]+', line)[0])
"@)
    & python $list (Join-Path $Root 'server\requirements.txt') "$Kit\python\Lib\site-packages"
    if ($LASTEXITCODE -ne 0) { throw 'サーバの部品を写せませんでした。' }
    Remove-Item -LiteralPath $list
    & robocopy.exe (Join-Path $Root 'server\app') "$Kit\server\app" /E /NFL /NDL /NJH /NJS /NP /XD __pycache__ | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'サーバを写せませんでした。' }
    & robocopy.exe (Join-Path $Root 'server\site') "$Kit\server\site" /E /NFL /NDL /NJH /NJS /NP | Out-Null      # the public pages, which are apart
    if ($LASTEXITCODE -ge 8) { throw 'ホームページの一式を写せませんでした。' }
    [IO.File]::WriteAllText("$Kit\server\run.py", @"
import os, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
os.chdir(here); sys.path.insert(0, str(here))
os.environ.update(SHEEPDOG_ENV='dev', SHEEPDOG_ALLOWED_HOSTS='127.0.0.1', SHEEPDOG_SUPPORT_CHAT='1',
                  SHEEPDOG_DB_URL='sqlite:///' + str(here / 'wizard.db'))
import uvicorn
sys.stdout = sys.stderr = open(here / 'server.log', 'a', encoding='utf-8', buffering=1)
uvicorn.run('app.main:app', host='127.0.0.1', port=int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
"@)
    # Results after installing: the server side (does not show names or email addresses)
    [IO.File]::WriteAllText("$Kit\server\result.py", @"
import pathlib, sqlite3
db = sqlite3.connect('file:' + (pathlib.Path(__file__).parent / 'wizard.db').as_posix() + '?mode=ro', uri=True)
for r in db.execute('select t.solo, t.share_at is not null, a.hostname, a.version, a.terms_ver, a.display_name <> "", a.last_seen, a.removed_at is not null '
                    'from agent a join tenant t on t.id = a.tenant_id order by a.id'):
    print('server: %s  PC=%s version=%s licence=%s help=%s user-name-kept=%s last=%s%s' % (
        'one person' if r[0] else 'organization', r[2], r[3], r[4] or '-', 'yes' if r[1] else 'no', 'yes' if r[5] else 'no', r[6], ' (removed)' if r[7] else ''))
"@)
    if (Test-Path -LiteralPath $Zip) { Remove-Item -LiteralPath $Zip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($Kit, $Zip, 'Fastest', $false)
    Say ("一式: {0} ({1:N0} MB)" -f $Zip, ((Get-Item -LiteralPath $Zip).Length / 1MB)) Green
}

if ($Prepare) { New-Kit; return }
if (-not $Credential) { throw '-Credential が要ります (例: $c = Get-Credential sheepdog)。' }

$s = New-PSSession -VMName $VMName -Credential $Credential
try {
    $model = Invoke-Command -Session $s { (Get-CimInstance Win32_ComputerSystem).Model }
    if ($model -ne 'Virtual Machine') { throw "相手が仮想マシンではありません ($model)。何もしていません。" }

    if ($Check) {
        Invoke-Command -Session $s -ArgumentList $There -ScriptBlock {
            param($d)
            foreach ($n in 'sheepdog', 'sheepdogsensor') {
                $v = Get-CimInstance Win32_BaseService -Filter "Name='$n'"
                "service: $n $(if ($v) { $v.State } else { 'none' })"
            }
            $tray = @(Get-Process sheepdogw -ErrorAction SilentlyContinue)
            "icon: $($tray.Count) running $(($tray | ForEach-Object { 'session ' + $_.SessionId }) -join ', ')"
            & "$d\python\python.exe" "$d\server\result.py" 2>&1 | ForEach-Object { "$_" }
            "asked: " + @(Select-String -LiteralPath "$d\server\server.log" -Pattern 'POST /api/v1/start ' -SimpleMatch).Count + " times whether the page is done"
            Select-String -LiteralPath "$d\server\server.log" -Pattern '" 5\d\d |Traceback|Error' | Select-Object -Last 5 | ForEach-Object { 'server log: ' + $_.Line }
        }
        return
    }

    $found = @(Invoke-Command -Session $s -ArgumentList $There -ScriptBlock {
        param($d)
        foreach ($n in 'sheepdog', 'sheepdogsensor') { if (Get-CimInstance Win32_BaseService -Filter "Name='$n'") { "サービス $n" } }
        foreach ($p in "$env:ProgramFiles\sheepdog", "$env:ProgramData\sheepdog", $d) { if (Test-Path -LiteralPath $p) { $p } }
    })
    if ($found.Count) {
        Say '仮想マシンに、前の sheepdog か、この確認の残りがあります。何もしていません。' Yellow
        $found | ForEach-Object { Say "  $_" Yellow }
        exit 1
    }
    if (-not (Test-Path -LiteralPath $Zip)) { New-Kit }

    $mark = 'before-setup-wizard ' + (Get-Date -Format 'yyyy-MM-dd HHmm')
    Say "チェックポイントを作る: $mark" Cyan
    Checkpoint-VM -Name $VMName -SnapshotName $mark
    # After the checkpoint, connect again
    Remove-PSSession $s
    $s = New-PSSession -VMName $VMName -Credential $Credential

    Say '仮想マシンへ届ける (1 分ほど)' Cyan
    Invoke-Command -Session $s -ArgumentList $There { param($d) $null = New-Item -ItemType Directory -Force $d }
    Copy-Item -LiteralPath $Zip -Destination "$There\kit.zip" -ToSession $s
    $ok = Invoke-Command -Session $s -ArgumentList $There, $Task -ScriptBlock {
        param($d, $task)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory("$d\kit.zip", $d)
        Remove-Item -LiteralPath "$d\kit.zip"
        $a = New-ScheduledTaskAction -Execute "$d\python\python.exe" -Argument "`"$d\server\run.py`"" -WorkingDirectory "$d\server"
        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
        $null = Register-ScheduledTask -TaskName $task -Action $a -Settings $set -Trigger (New-ScheduledTaskTrigger -AtStartup) -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force
        Start-ScheduledTask -TaskName $task
        for ($i = 0; $i -lt 40; $i++) {
            Start-Sleep -Milliseconds 750
            try { if ((Invoke-WebRequest 'http://127.0.0.1:8099/signup' -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200) { break } } catch { }
        }
        if ($i -ge 40) { return $false }
        Copy-Item -LiteralPath "$d\sheepdog-setup.exe" -Destination "$env:PUBLIC\Desktop\sheepdog-setup.exe"
        $true
    }
    if (-not $ok) { throw "仮想マシンの中で、試験用のサーバが起きませんでした ($There\server\server.log)。" }
    Say '用意できました。仮想マシンにサインインして、デスクトップの sheepdog-setup を開いてください。' Green
    Say "終わったら、チェックポイント「$mark」に戻せば元どおりです。"
    if (-not (Get-Process vmconnect -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like "*$VMName*" })) { Start-Process vmconnect.exe -ArgumentList 'localhost', $VMName }
} finally { if ($s) { Remove-PSSession $s } }
