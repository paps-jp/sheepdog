# Many documents renamed or replaced by one program (src\manyfiles.c), from the kernel sensor to the
# detection, INSIDE a Hyper-V test VM that has sheepdog. Nothing runs on this PC but ssh and scp.
#
#   tests\run-agent-tests.bat build ; scripts\vm-manyfiles.ps1          # about two minutes
#   scripts\vm-manyfiles.ps1 -Restore                                   # only puts back what was there before
#
# The installed service gets this build and these rules for the length of the run; then the program, the
# rules, everything in its data folder (with the queue) and its settings are put back. The VM may be
# registered with the real server: the firewall keeps the service from sending anything until the queue
# is the old one again. The VM is for one at a time: ask first when
# another session may be using it. No virus and no encryption: a small program made in the VM writes
# random bytes over documents that it made itself, in a folder of its own.
param([string]$SshHost = 'sheepdog-vm', [switch]$Restore)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ssh = Join-Path $env:windir 'System32\OpenSSH\ssh.exe'; $scp = Join-Path $env:windir 'System32\OpenSSH\scp.exe'
$opt = '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10'

$there = @'
param([switch]$Restore)
$ErrorActionPreference = 'Stop'
$pf = Join-Path $env:ProgramFiles 'sheepdog'; $d = 'C:\sheepdog-mf'; $keep = 'C:\sheepdog-mf-before'; $reg = 'HKLM:\SOFTWARE\sheepdog'; $wall = 'sheepdog-mf-test'
$docs = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'sheepdog-mf-test'
$script:bad = 0
function Check([string]$what, $ok, [string]$more = '') { if (-not $ok) { $script:bad++ }; "[$(if ($ok) { 'OK' } else { 'NG' })] $what $more".TrimEnd() }
function Stop-Dog { Stop-Service sheepdog -Force; (Get-Service sheepdog).WaitForStatus('Stopped', '00:00:40'); Start-Sleep 1 }
function Start-Dog { Start-Service sheepdog; (Get-Service sheepdog).WaitForStatus('Running', '00:00:40') }
# (a program that has just ended, or is looked at by the antivirus, keeps its file for a moment)
function Copy-Over([string]$from, [string]$to) {
    foreach ($i in 1..30) { try { Copy-Item $from $to -Force; return } catch { if ($i -eq 30) { throw }; Start-Sleep 1 } }
}
function Get-Settings { $k = Get-Item $reg; ConvertTo-Json -Compress @($k.GetValueNames() | Sort-Object | ForEach-Object { [pscustomobject]@{ name = $_; kind = "$($k.GetValueKind($_))"; value = $k.GetValue($_) } }) }
function Put-Back {
    if (-not (Test-Path "$keep\whole.txt")) {          # nothing was changed yet but these
        Get-NetFirewallRule -Name $wall -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        if ((Get-Service sheepdog).Status -ne 'Running') { Start-Dog }
        if (Test-Path $keep) { Remove-Item $keep -Recurse -Force }
        'nothing to put back'; return
    }
    Stop-Dog
    Copy-Over "$keep\sheepdog.exe" "$pf\sheepdog.exe"
    Copy-Over "$keep\sheepdog.rules" "$pf\rules\sheepdog.rules"
    foreach ($n in Get-ChildItem "$keep\top" -File) { Copy-Item $n.FullName "$pf\$($n.Name)" -Force }
    $null = robocopy "$keep\data" "$pf\data" /MIR /R:3 /W:1       # also takes away what was written since
    $old = @{}; (Get-Content "$keep\settings.json" -Raw | ConvertFrom-Json) | ForEach-Object { $old[$_.name] = $_ }
    $k = Get-Item $reg
    foreach ($n in $k.GetValueNames()) { if (-not $old.ContainsKey($n)) { Remove-ItemProperty $reg $n } }
    foreach ($o in $old.Values) { if ("$($k.GetValue($o.name))" -ne "$($o.value)") { Set-ItemProperty $reg $o.name $o.value -Type $o.kind } }
    $size = { param($f) if (Test-Path $f) { (Get-Item $f).Length } else { 0 } }
    $same = (& $size "$pf\data\spool.jsonl") -eq (& $size "$keep\data\spool.jsonl") -and -not (Select-String -LiteralPath "$pf\data\spool.jsonl" -Pattern 'sheepdog-mf-test' -SimpleMatch -Quiet -ErrorAction SilentlyContinue)
    Check 'put back: the program and the rules' ((Get-FileHash "$pf\sheepdog.exe").Hash -eq (Get-FileHash "$keep\sheepdog.exe").Hash -and
        (Get-FileHash "$pf\rules\sheepdog.rules").Hash -eq (Get-FileHash "$keep\sheepdog.rules").Hash)
    Check 'put back: the settings' ((Get-Settings) -eq [IO.File]::ReadAllText("$keep\settings.json"))
    Check 'put back: the queue, with nothing of this run' $same
    if (-not $same) { 'the service stays stopped and shut off from the network, so that nothing of this run is sent: look first'; return }
    Get-NetFirewallRule -Name $wall -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Start-Dog
    "version $((Get-Item "$pf\sheepdog.exe").VersionInfo.FileVersion), $((Get-Service sheepdog).Status), queue $(& $size "$pf\data\spool.jsonl") bytes"
    Remove-Item $keep, $d -Recurse -Force
    if (Test-Path $docs) { Remove-Item $docs -Recurse -Force }
}
if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine') { 'not a virtual machine: nothing was done'; exit 3 }
if ($Restore) { Put-Back; exit $script:bad }
if (Test-Path $keep) { "$keep is there: a run was cut off. First: scripts\vm-manyfiles.ps1 -Restore"; exit 3 }
foreach ($n in 'sheepdog', 'sheepdogsensor') { if ("$((Get-Service $n -ErrorAction SilentlyContinue).Status)" -ne 'Running') { "$n does not run in the VM: nothing was done"; exit 3 } }

if (Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }) { 'the firewall is off in the VM: nothing was done'; exit 3 }
if (Test-Path "$pf\sheepdog-gate-1.dll") { 'the part in PowerShell is installed: this script does not put that back. Nothing was done'; exit 3 }

# first: nothing goes out any more, and what is there now is kept. Everything else comes after it
$null = New-Item -ItemType Directory $keep, "$keep\top"
try {
    $null = New-NetFirewallRule -Name $wall -DisplayName $wall -Direction Outbound -Action Block -Program "$pf\sheepdog.exe" -Profile Any
    Stop-Dog
    [IO.File]::WriteAllText("$keep\settings.json", (Get-Settings))
    Copy-Item "$pf\sheepdog.exe" $keep; Copy-Item "$pf\rules\sheepdog.rules" $keep
    Get-ChildItem $pf -File | Where-Object Extension -in '.json', '.jsonl', '.tsv' | Copy-Item -Destination "$keep\top"
    $null = robocopy "$pf\data" "$keep\data" /E /R:3 /W:1
    if ($LASTEXITCODE -ge 8) { throw 'the data folder could not be copied' }
    Set-Content "$keep\whole.txt" 'whole'
    Start-Dog
    Start-Sleep 8

# the program that does it. Each way gets a copy of its own: sheepdog counts by program
Add-Type -OutputType ConsoleApplication -OutputAssembly "$d\helper.exe" -TypeDefinition @"
using System; using System.IO; using System.IO.Compression; using System.Threading;
static class P { static void Main(string[] a) {
    var r = new Random();
    if (a[0] == "busy") {       /* ordinary work: files that are no business of this part */
        for (int i = 0; i < 3000; i++) File.WriteAllText(Path.Combine(a[1], "note " + i + ".txt"), "x");
        return;
    }
    foreach (var f in Directory.GetFiles(a[1])) {
        var b = new byte[9000]; r.NextBytes(b);
        if (a[0] == "rename") { File.WriteAllBytes(f, b); File.Move(f, f + ".k7q"); }
        if (a[0] == "replace") { File.WriteAllBytes(f + ".m4z", b); File.Delete(f); }
        if (a[0] == "copy") File.WriteAllBytes(f + ".v8c", b);
        if (a[0] == "tidy") File.Move(f, f + ".done");
        if (a[0] == "pack") { using (var z = new GZipStream(File.Create(f + ".gz"), CompressionMode.Compress)) z.Write(b, 0, b.Length); File.Delete(f); }
        Thread.Sleep(20);
    }
} }
"@
$ways = [ordered]@{ rename = 'docx'; replace = 'xlsx'; copy = 'docx'; tidy = 'pdf'; pack = 'csv'; shell = 'docx' }
$text = 'Minutes of the meeting. ' * 300
foreach ($w in $ways.Keys) {
    $null = New-Item -ItemType Directory -Force "$docs\$w"
    Copy-Item "$d\helper.exe" "$d\mf-$w.exe"
    foreach ($i in 1..15) {
        $f = "$docs\$w\report $i.$($ways[$w])"
        [IO.File]::WriteAllText($f, $text); [IO.File]::SetCreationTime($f, (Get-Date).AddDays(-2))
    }
}
function Measure-Busy([string]$name) {
    $null = New-Item -ItemType Directory -Force "$docs\$name"
    $p = Get-Process sheepdog; $a = $p.TotalProcessorTime.TotalMilliseconds
    & "$d\helper.exe" busy "$docs\$name"
    Start-Sleep 5
    $p.Refresh(); [int]($p.TotalProcessorTime.TotalMilliseconds - $a)
}
$busy = @(Measure-Busy busy1)

    Stop-Dog
    Copy-Over "$d\sheepdog.exe" "$pf\sheepdog.exe"
    Copy-Over "$d\sheepdog.rules" "$pf\rules\sheepdog.rules"
    Start-Dog
    Start-Sleep 8
    Check 'this build runs as the service, with the sensor' ((Get-Process sheepdog).Path -eq "$pf\sheepdog.exe" -and (Get-FileHash "$pf\sheepdog.exe").Hash -eq (Get-FileHash "$d\sheepdog.exe").Hash -and (Get-Service sheepdogsensor).Status -eq 'Running')
    $busy += Measure-Busy busy2

    $began = Get-Date
    $run = foreach ($w in 'rename', 'replace', 'copy', 'tidy', 'pack') { Start-Process "$d\mf-$w.exe" -ArgumentList $w, "`"$docs\$w`"" -PassThru -WindowStyle Hidden }
    $sh = @"
`$r = New-Object Random
Get-ChildItem '$docs\shell' | ForEach-Object { `$b = New-Object byte[] 9000; `$r.NextBytes(`$b); [IO.File]::WriteAllBytes(`$_.FullName, `$b); Rename-Item `$_.FullName (`$_.Name + '.q9p') }
"@
    Set-Content "$d\shell.ps1" $sh
    $run += Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$d\shell.ps1" -PassThru -WindowStyle Hidden
    $run | ForEach-Object { $null = $_.WaitForExit(20000) }

    $want = [ordered]@{
        rename = 'ransom_files_locked'; replace = 'ransom_files_locked'; shell = 'ransom_files_locked'; pack = 'many_files_packed'; copy = ''; tidy = '' }
    $mark = @{ rename = '*.k7q'; replace = '*.m4z'; shell = '*.q9p'; pack = '*.gz'; copy = '*.v8c'; tidy = '*.done' }
    $ours = 'ransom_files_locked', 'ransom_files_locked_signed', 'ransom_files_remote', 'ransom_files_unproven', 'many_files_packed'
    function Read-Ours {
        $fs = New-Object IO.FileStream("$pf\data\alerts.jsonl", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { $t = (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)).ReadToEnd() } finally { $fs.Dispose() }
        foreach ($l in $t -split "`n") { if ($l -match '"rule_id":"([^"]+)"' -and $Matches[1] -in $ours -and $l.Contains('sheepdog-mf-test')) { [pscustomobject]@{ id = $Matches[1]; line = $l } } }
    }
    # all of it is over after this long: the last time a file is asked about that is still of interest comes before it
    $first = $null
    while (((Get-Date) - $began).TotalSeconds -lt 40) {
        $got = @(Read-Ours)
        if (-not $first -and $got.Count) { $first = [int]((Get-Date) - $began).TotalSeconds }
        Start-Sleep 1
    }
    foreach ($w in $want.Keys) {
        $of = @($got | Where-Object { $_.line.Contains($mark[$w]) })
        $ids = ($of | ForEach-Object id) -join ', '
        if ($want[$w]) { Check "$w`: told once, as $($want[$w])" ($of.Count -eq 1 -and $ids -eq $want[$w]) "(got: $ids)" }
        else { Check "$w`: nothing is said" ($of.Count -eq 0) "(got: $ids)" }
    }
    Check 'no document''s name in what is told' (-not ($got | Where-Object { $_.line -match 'report \d' }))
    Check 'nothing left the VM: what was found still waits in the queue' ((Select-String -LiteralPath "$pf\data\spool.jsonl" -Pattern 'ransom_files_locked' -SimpleMatch -Quiet -ErrorAction SilentlyContinue) -eq $true)
    "the first was there after about $first s"
    "3000 ordinary files: the service needed $($busy[0]) ms of processor time before, $($busy[1]) ms with this build"
    "--- one of them, as it is written down"
    ($got | Select-Object -First 1).line
} catch { $script:bad++; "stopped: $_" } finally { Put-Back }
if ($script:bad) { "[FAILED] $script:bad"; exit 1 }
'ALL OK (in the VM)'
'@

$tmp = Join-Path $root 'build\vm-manyfiles-in.ps1'
[IO.File]::WriteAllText($tmp, $there, [Text.UTF8Encoding]::new($true))
function In-VM([string]$line) { & $ssh @opt $SshHost $line 2>&1 | ForEach-Object { "$_" } }
if ((In-VM '(Get-CimInstance Win32_ComputerSystem).Model') -notcontains 'Virtual Machine') { throw "the other end ($SshHost) does not answer, or is not a virtual machine: nothing was done" }
$null = In-VM 'New-Item -ItemType Directory -Force C:\sheepdog-mf'
$files = @($tmp)
if (-not $Restore) {
    $exe = Join-Path $root 'build\sheepdog.exe'
    if (-not (Test-Path $exe)) { throw 'build first: .\build.bat' }
    $files += $exe, (& (Join-Path $PSScriptRoot 'rules-all.ps1'))
}
& $scp @opt -q @files "${SshHost}:C:/sheepdog-mf/"
if ($LASTEXITCODE) { throw 'the files could not be copied into the VM: nothing was done' }
& $ssh @opt $SshHost "powershell -NoProfile -ExecutionPolicy Bypass -File C:\sheepdog-mf\vm-manyfiles-in.ps1$(if ($Restore) { ' -Restore' })"
exit $LASTEXITCODE
