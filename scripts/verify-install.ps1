# End-to-end check from install to uninstall. Run once in an elevated PowerShell.
#
#   A  Prerequisites   elevation, x64, package contents and signatures, no test signing,
#                      no earlier sheepdog left on this PC, the server can be reached
#   B  Install         <package>\sheepdog.exe setup --quiet --server <url> --token <registration code>
#   C  After install   file layout and ACLs, the service, the driver (fltmc), status.json,
#                      where the registration data and the key are kept, the uninstall entry and
#                      the Run key, the local page (http://127.0.0.1:27604/)
#   C2 Reinstall       <package>\sheepdog.exe setup --quiet (no server and no registration code)
#                      Installs again while the service and the tray are running. Checks that the
#                      service is restarted, that no old package of another version stays in the
#                      driver store, that no temporary file from the replacement (*.new-*) stays,
#                      that the registration data and the key do not change, and that the setup log
#                      has no failure line. -SkipReinstall skips this phase.
#   D  Uninstall       <package>\sheepdog.exe uninstall --quiet
#                      (uninstall without --quiet shows a confirmation window and an elevation
#                      prompt, so it is not used)
#   E  Leftovers       service, driver, folder, Run key, uninstall entry, registration data
#
# Once B has started, D and E always run, whatever fails on the way. If the script stops at A,
# nothing was installed on the PC, so nothing is uninstalled either.
#
# So that the cause can be traced when something goes wrong, these are also copied to the log:
#   - the lines setup and uninstall print (standard output and standard error)
#   - the service log  C:\Program Files\sheepdog\data\sheepdog.log (uninstall deletes it, so it is
#     copied before D)
#   - the setup log    the part of %windir%\Temp\sheepdog-setup.log added by this run (when there
#     is an NG)
#
# Usage (elevated PowerShell):
#   .\scripts\verify-install.ps1 -Token XXXX-XXXX-XXXX
#   .\scripts\verify-install.ps1 -Server https://console.example.org -Token XXXX-XXXX-XXXX
#
# Dry run (does not change the PC; also works without elevation):
#   .\scripts\verify-install.ps1 -WhatIf
#
# In a virtual machine, together with a driver that Microsoft has not signed yet (the third run in
# docs\vm-test-guide.ja.md):
#   .\verify-install.ps1 -TestSignedDriver -AllowHttp -Server http://<server>:8099 -Token XXXX-XXXX-XXXX -PackageDir <package>
#   A driver with a test signature is accepted; in return the script requires a virtual machine and
#   test signing mode. This does not confirm that the driver loads with its production signature.
#
# The result goes to the screen and to dist\verify-install-<date-time>.log. The exit code is 1 if
# there is even one NG, otherwise 0.
#
# Notes:
#   - Uninstall also deletes this PC's sheepdog registration data (HKLM\SOFTWARE\sheepdog).
#     On a PC that already has sheepdog, the script stops at A unless -ReplaceExisting is given.
#   - The driver can stay in memory until a restart even after it is uninstalled (this is how
#     Windows works). In E, anything left in a way that clearly goes away after a restart is a
#     [WARN]. Until then sheepdog cannot be installed again (setup stops with exit code 15), so
#     restart first if you want to run the check again.
#   - Enrollment is only done with an https:// server. http:// is accepted only for this PC itself
#     (127.0.0.1 / localhost) and when -AllowHttp is given (for test environments).
#   - Issue the registration code with the "Issue a registration code" button (「登録コードを発行する」)
#     on the PCs page (「パソコン」) of the console. It works for 7 days (the server default). A PC
#     enrolled by this check stays in the console's list after the uninstall; remove it there with
#     "Remove" (「削除」).
#
# Works in both Windows PowerShell 5.1 and PowerShell 7.

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # Address of the management server. The default is the development server (python server\dev_server.py).
    [string]$Server = 'http://127.0.0.1:8099',

    # Registration code (issued on the console's PCs page, 「パソコン」). Asked for when omitted.
    [string]$Token,

    # Package folder. When omitted: dist\sheepdog-<version> (or the -unsigned one if that is missing).
    [string]$PackageDir,

    # Where to write the log. When omitted: dist\verify-install-<date-time>.log.
    [string]$LogFile,

    # Go on even if sheepdog is already installed or enrolled on this PC (it is removed at the end).
    [switch]$ReplaceExisting,

    # Uninstall with the installed exe (the same as QuietUninstallString in the uninstall entry).
    # The running exe renames itself out of the way and is deleted later; this checks that as well.
    [switch]$UninstallFromInstalled,

    # Allow enrollment with an http:// server (passes --allow-http to setup). For test environments.
    [switch]$AllowHttp,

    # Skip the reinstall phase (C2).
    [switch]$SkipReinstall,

    # Accept a package whose driver has a test signature (added by scripts\make-vm-kit.ps1) instead of
    # Microsoft's. Virtual machines only. Requires test signing mode to be on.
    [switch]$TestSignedDriver
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 started from PowerShell 7 inherits PSModulePath with 7's folders in it, and
# may then fail to load standard commands (Get-FileHash, Get-AuthenticodeSignature).
# When running on 5.1, take 7's module folders out.
if ($PSVersionTable.PSVersion.Major -lt 6 -and $env:PSModulePath) {
    $own = Join-Path $PSHOME 'Modules'
    $keep = @($env:PSModulePath -split ';' | Where-Object { $_ -and $_ -notmatch '\\PowerShell\\' })
    if ($keep -notcontains $own) { $keep += $own }
    $env:PSModulePath = $keep -join ';'
}

# -WhatIf is handled by this script (so that it does not also stop the New-Item that makes the log folder)
$script:DryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false

$script:Root        = Split-Path -Parent $PSScriptRoot
$script:Results     = New-Object System.Collections.ArrayList
$script:Phase       = ''
$script:LogPath     = $null
$script:Secret      = $null      # a string that must not appear in the log (the registration code)
$script:LocalPort   = 27604
$script:AgentSvc    = 'sheepdog'
$script:SensorSvc   = 'sheepdogsensor'
$script:Altitude    = '385200'
$script:UninstKey   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\sheepdog'
$script:RunKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$script:RunValue    = 'sheepdog-tray'
$script:StateKey    = 'HKLM:\SOFTWARE\sheepdog'
$script:SecretKey   = 'HKLM:\SOFTWARE\sheepdog\secret'
$script:SetupLog    = Join-Path $env:windir 'Temp\sheepdog-setup.log'
$script:AsideMark   = '.old-'    # name given to a file that was in use and could not be deleted (SD_ASIDE_MARK in install.c)
$script:NewMark     = '.new-'    # name of the temporary file that exists only during a replacement (copy_one in install.c)
$script:RebootNeeded  = $false
$script:SetupLogStart = [int64]0
$pf = $env:ProgramW6432
if (-not $pf) { $pf = $env:ProgramFiles }
$script:InstallDir  = Join-Path $pf 'sheepdog'

# ============================================================ Log and results

function Write-Log([string]$text, [string]$color) {
    if ($script:Secret) { $text = $text.Replace($script:Secret, '<登録コード>') }
    if ($color) { Write-Host $text -ForegroundColor $color } else { Write-Host $text }
    if ($script:LogPath) {
        [IO.File]::AppendAllText($script:LogPath, $text + "`r`n", (New-Object System.Text.UTF8Encoding($true)))
    }
}

function Start-Phase([string]$title) {
    $script:Phase = $title
    Write-Log ''
    Write-Log "===== $title =====" 'Cyan'
}

function Add-Result([string]$status, [string]$name, [string]$detail) {
    [void]$script:Results.Add([pscustomobject]@{ Phase = $script:Phase; Status = $status; Name = $name; Detail = $detail })
    $tag = "[$status]"
    if ($status -eq 'OK') { $tag = '[ OK ]' } elseif ($status -eq 'NG') { $tag = '[ NG ]' }
    $color = switch ($status) { 'OK' { 'Green' } 'NG' { 'Red' } 'WARN' { 'Yellow' } 'SKIP' { 'DarkGray' } default { 'Gray' } }
    $line = "$tag $name"
    if ($detail) { $line += "  -- $detail" }
    Write-Log $line $color
}
function Ok([string]$name, [string]$detail)   { Add-Result 'OK'   $name $detail }
function Ng([string]$name, [string]$detail)   { Add-Result 'NG'   $name $detail }
function Warn([string]$name, [string]$detail) { Add-Result 'WARN' $name $detail }
function Skip([string]$name, [string]$detail) { Add-Result 'SKIP' $name $detail }
function Info([string]$name, [string]$detail) { Add-Result 'INFO' $name $detail }

# One check. If it throws, only that check becomes NG and the script goes on.
function Check([string]$name, [scriptblock]$body) {
    try { & $body }
    catch { Ng $name "確かめている途中でエラー: $($_.Exception.Message)" }
}

function Get-NgCount([string]$phase) {
    return @($script:Results | Where-Object { $_.Status -eq 'NG' -and (-not $phase -or $_.Phase -eq $phase) }).Count
}

# ============================================================ Helpers

# Runs an external command and returns its output (standard error too) as an array of lines. The exit code is in $LASTEXITCODE.
function Invoke-Native([string]$file, [string[]]$arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { return @(& $file @arguments 2>&1 | ForEach-Object { "$_" }) }
    finally { $ErrorActionPreference = $old }
}

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Sha256([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Result of sc.exe query. The state is read as a number (so the display language does not matter).
#   1 = stopped, 4 = running. Exists = $false means "there is no service with that name".
function Get-ScState([string]$name) {
    $lines = @(Invoke-Native "$env:windir\System32\sc.exe" @('query', $name))
    $code = $LASTEXITCODE
    $state = 0
    foreach ($l in $lines) { if ($l -match 'STATE\s*:\s*(\d+)') { $state = [int]$Matches[1]; break } }
    return [pscustomobject]@{ Exists = ($code -eq 0); State = $state; ExitCode = $code }
}

# The service's registry key, or $null if there is none. DeleteFlag = 1 means "waiting for deletion (goes away after a restart)".
function Get-SvcReg([string]$name) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    $p = Get-ItemProperty -LiteralPath $key
    $get = { param($n) if ($p.PSObject.Properties[$n]) { $p.$n } else { $null } }
    return [pscustomobject]@{
        ImagePath  = (& $get 'ImagePath')
        Start      = (& $get 'Start')
        ObjectName = (& $get 'ObjectName')
        DeleteFlag = ((& $get 'DeleteFlag') -eq 1)
    }
}

# Returns the altitude on the sensor's line in the output of fltmc filters, or $null if there is none.
function Find-FilterAltitude([string[]]$lines) {
    foreach ($l in $lines) {
        if ($l -match "^\s*$([regex]::Escape($script:SensorSvc))\s+\d+\s+([0-9.]+)") { return $Matches[1] }
    }
    return $null
}

# The sensor's INFs (C:\Windows\INF\oemNN.inf) and folders left in the driver store.
function Get-DriverStoreLeftovers {
    $found = @()
    foreach ($f in @(Get-ChildItem -Path (Join-Path $env:windir 'INF') -Filter 'oem*.inf' -ErrorAction SilentlyContinue)) {
        $t = ''
        try { $t = [IO.File]::ReadAllText($f.FullName) } catch { continue }
        if ($t.IndexOf($script:SensorSvc, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
            $t.IndexOf('sheepdog-sensor.sys', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $found += $f.FullName }
    }
    $repo = Join-Path $env:windir 'System32\DriverStore\FileRepository'
    foreach ($d in @(Get-ChildItem -Path $repo -Filter 'sheepdog-sensor.inf_*' -ErrorAction SilentlyContinue)) { $found += $d.FullName }
    return ,@($found)
}

# Takes DriverVer out of the INF text. Removes spaces and ignores everything from ";" on (the same as inf_is_sensor in install.c).
function Get-InfDriverVer([string]$text) {
    if ($text -match '(?im)^[ \t]*DriverVer[ \t]*=([^;\r\n]*)') { return ($Matches[1] -replace '[ \t]', '') }
    return ''
}

# Reads an INF. It can be UTF-16, so NULs are removed before searching (the same as install.c).
function Read-InfText([string]$path) {
    try {
        $bytes = [IO.File]::ReadAllBytes($path)
        return [Text.Encoding]::GetEncoding(28591).GetString($bytes).Replace([string][char]0, '')
    } catch { return '' }
}

# The sensor packages in the driver store (C:\Windows\INF\oemNN.inf) and their DriverVer.
# Uses the same rule as setup does to recognize an "old package" (sensor_packages in install.c).
function Get-SensorPackages([string]$infDir = (Join-Path $env:windir 'INF')) {
    $found = @()
    foreach ($f in @(Get-ChildItem -Path $infDir -Filter 'oem*.inf' -ErrorAction SilentlyContinue)) {
        if ($f.Name -notmatch '^oem\d+\.inf$') { continue }
        $t = Read-InfText $f.FullName
        if ($t.IndexOf($script:SensorSvc, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
            $t.IndexOf('sheepdog-sensor.sys', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $found += [pscustomobject]@{ Name = $f.Name; DriverVer = (Get-InfDriverVer $t) }
        }
    }
    return ,@($found)
}

# Is the driver store's only sheepdog package the version in the distribution package?
# If an old package of another version stays, Windows can go back to the old version after a restart
# (seen in a virtual machine; setup removes the old packages once the new one is in:
# drop_older_packages in install.c).
function Test-SensorStore([string]$name) {
    $want = Get-InfDriverVer (Read-InfText (Join-Path $script:PackageDir 'driver\sheepdog-sensor.inf'))
    $pk = Get-SensorPackages       # do not wrap in @( ) (the function returns the array as a single value)
    $list = (@($pk | ForEach-Object { "$($_.Name) = $($_.DriverVer)" })) -join '、'
    if (-not $want) { Warn $name "配布物の INF から DriverVer を読めなかった。ドライバストア: $list"; return }
    if ($pk.Count -eq 0) { Ng $name "ドライバストアに sheepdog の一式が無い (配布物は DriverVer $want)"; return }
    $other = @($pk | Where-Object { $_.DriverVer -ne $want })
    if ($other.Count) {
        Ng $name ("配布物 (DriverVer $want) と版の違う一式がある: $list。残っていると、再起動のあと古い版に戻ることがある " +
                  '(setup が外すはず。導入の記録の「older kernel sensor package」の行を見る)')
    }
    elseif ($pk.Count -gt 1) { Warn $name "同じ版 (DriverVer $want) の一式が $($pk.Count) 個ある: $list" }
    else { Ok $name $list }
}

# Whether test signing, or running without signature checks, is on in the current boot.
#   CodeIntegrityOptions: 0x01 = signature checks are on, 0x02 = test signing mode.
function Get-CodeIntegrity {
    if (-not ('SheepdogVerify.Ci' -as [type])) {
        Add-Type -Namespace SheepdogVerify -Name Ci -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct Info { public uint Length; public uint Options; }
[DllImport("ntdll.dll")]
public static extern int NtQuerySystemInformation(int cls, ref Info info, int len, out int ret);
public static long Query() {
    Info i = new Info(); i.Length = 8; int ret;
    int st = NtQuerySystemInformation(103, ref i, 8, out ret);
    return st != 0 ? -1 : (long)i.Options;
}
'@
    }
    $opt = [SheepdogVerify.Ci]::Query()
    $boot = ''
    try { $boot = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions } catch { }
    return [pscustomobject]@{
        Known       = ($opt -ge 0)
        Enabled     = ($opt -ge 0 -and ($opt -band 0x01) -ne 0)
        TestSign    = (($opt -ge 0 -and ($opt -band 0x02) -ne 0) -or $boot -match 'TESTSIGNING')
        NoIntegrity = ($boot -match 'DISABLE_INTEGRITY_CHECKS|NOINTEGRITYCHECKS')
        Hvci        = ($opt -ge 0 -and ($opt -band 0x400) -ne 0)
        Raw         = ('0x{0:X}' -f $opt)
        BootOptions = $boot.Trim()
    }
}

# Sends a GET to the page on 127.0.0.1 with the given Host. $null if it cannot connect.
function Invoke-LocalHttp([string]$path, [string]$hostHeader, [int]$timeoutMs = 4000) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect('127.0.0.1', $script:LocalPort, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($timeoutMs)) { return $null }
        try { $c.EndConnect($iar) } catch { return $null }
        $s = $c.GetStream()
        $s.ReadTimeout = $timeoutMs
        $s.WriteTimeout = $timeoutMs
        $req = [Text.Encoding]::ASCII.GetBytes("GET $path HTTP/1.1`r`nHost: $hostHeader`r`nConnection: close`r`n`r`n")
        $s.Write($req, 0, $req.Length)
        $ms = New-Object IO.MemoryStream
        $buf = New-Object byte[] 8192
        try {
            while ($true) {
                $n = $s.Read($buf, 0, $buf.Length)
                if ($n -le 0) { break }
                $ms.Write($buf, 0, $n)
            }
        } catch { }   # the other side closed first: judge by what was read so far
        $text = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $cut = $text.IndexOf("`r`n`r`n")
        if ($cut -lt 0) { return $null }
        $status = 0
        if ($text -match '^HTTP/1\.\d (\d{3})') { $status = [int]$Matches[1] }
        return [pscustomobject]@{ Status = $status; Headers = $text.Substring(0, $cut); Body = $text.Substring($cut + 4) }
    } finally { $c.Close() }
}

# Reads the data the page is built from (/api/state). $null if it does not come back as JSON.
function Get-LocalState {
    $r = Invoke-LocalHttp '/api/state' "127.0.0.1:$($script:LocalPort)"
    if (-not $r -or $r.Status -ne 200) { return $null }
    try { return ($r.Body | ConvertFrom-Json) } catch { return $null }
}

function Test-LocalPortOpen {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect('127.0.0.1', $script:LocalPort, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(800)) { return $false }
        try { $c.EndConnect($iar); return $true } catch { return $false }
    } finally { $c.Close() }
}

# Runs sheepdog.exe and returns its exit code and output. The output also goes to the log.
function Invoke-Agent([string]$exe, [string[]]$arguments, [int]$timeoutSec) {
    $tmp = Join-Path $env:TEMP ("sheepdog-verify-{0}-{1}" -f $PID, [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $outFile = "$tmp.out.txt"
    $errFile = "$tmp.err.txt"
    try {
        $p = Start-Process -FilePath $exe -ArgumentList $arguments -NoNewWindow -PassThru `
                           -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        $null = $p.Handle   # without this, Windows PowerShell 5.1 does not give ExitCode
        $timedOut = -not $p.WaitForExit($timeoutSec * 1000)
        if ($timedOut) { try { $p.Kill() } catch { } }
        $p.WaitForExit()
        $lines = @()
        foreach ($f in $outFile, $errFile) {
            if (Test-Path -LiteralPath $f) { $lines += @([IO.File]::ReadAllLines($f, [Text.Encoding]::UTF8)) }
        }
        foreach ($l in $lines) { Write-Log "    | $l" 'DarkGray' }
        return [pscustomobject]@{ ExitCode = $p.ExitCode; TimedOut = $timedOut; Lines = $lines }
    } finally {
        Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue
    }
}

function Get-SetupExitText($code) {
    switch ($code) {
        0  { return '成功' }
        1  { return 'サーバのアドレスか登録コードが足りない' }
        2  { return 'サーバにつながらない' }
        3  { return 'サーバが登録コードを受け付けない (まちがい、期限切れ、取り消し済み)' }
        4  { return '登録の情報を保存できない' }
        5  { return '登録のその他の失敗' }
        10 { return 'プログラムのファイルを置けない' }
        11 { return 'サービスを登録できない、または動き出さない' }
        12 { return '管理者として実行していない' }
        13 { return '配布物のファイルが足りない (exe 2 本と rules\sheepdog.rules が要る)' }
        14 { return 'サーバのアドレスが https:// ではない (登録は https にだけ行う)' }
        15 { return '前の取り外しが終わっていない (PC を再起動してから入れる)' }
        default { return '不明な終了コード' }
    }
}

function Get-UninstallExitText($code) {
    switch ($code) {
        0  { return '成功' }
        11 { return 'サービスを消せなかった。ほかは何も消さずに止まり、サービスを動かし直している (やり直せる)' }
        12 { return '管理者として実行していない' }
        default { return '不明な終了コード' }
    }
}

# Length of a log file (0 if there is none). Remembered so that only the added part is read later.
function Get-FileLength([string]$path) {
    try { if (Test-Path -LiteralPath $path -PathType Leaf) { return (Get-Item -LiteralPath $path).Length } } catch { }
    return [int64]0
}

# Reads a log file even while another process is writing to it. Returns only what is after $fromByte,
# at most the last $maxLines lines. Empty if it cannot be read.
function Read-LogTail([string]$path, [int64]$fromByte, [int]$maxLines) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return ,@() }
    try {
        $fs = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
                                       ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            if ($fromByte -gt 0 -and $fromByte -le $fs.Length) { [void]$fs.Seek($fromByte, [IO.SeekOrigin]::Begin) }
            $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
            $lines = @($sr.ReadToEnd() -split "`r?`n" | Where-Object { $_ })
        } finally { $fs.Dispose() }
        if ($lines.Count -gt $maxLines) { $lines = @($lines[($lines.Count - $maxLines)..($lines.Count - 1)]) }
        return ,@($lines)
    } catch { return ,@() }
}

# Copies a log into this check's own log
function Copy-LogIntoReport([string]$title, [string]$path, [int64]$fromByte, [int]$maxLines) {
    $lines = Read-LogTail $path $fromByte $maxLines
    if ($lines.Count -eq 0) { Write-Log "  $title ($path): 写す行が無い (ファイルが無いか、読めないか、増えていない)" 'DarkGray'; return }
    Write-Log "  $title ($path) の最後の $($lines.Count) 行:" 'DarkGray'
    foreach ($l in $lines) { Write-Log "    | $l" 'DarkGray' }
}

# (Get-KeyAclProblems) Whether a registry key's permissions (RegistrySecurity) allow only SYSTEM and
# Administrators (SD_SECRET_SDDL in state.c). Returns the list of problems (empty = as expected).
# (Get-RegKeyAcl) Reads a registry key's ACL. Given a registry path, Get-Acl -LiteralPath in Windows
# PowerShell 5.1 fails with "the path does not exist" even when the key exists. -Path can read it
# (the key names passed here have no wildcard characters).
function Get-RegKeyAcl([string]$keyPath) {
    return (Get-Acl -Path $keyPath)
}

function Get-KeyAclProblems($acl) {
    $allowed = 'S-1-5-18', 'S-1-5-32-544'
    $problems = @()
    if (-not $acl.AreAccessRulesProtected) { $problems += '親のキーの権限を引き継いでいる (継承が切れていない)' }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) { $problems += '許可が 1 つも無い' }
    foreach ($r in $rules) {
        if ($r.AccessControlType -eq 'Allow' -and $allowed -notcontains $r.IdentityReference.Value) {
            $problems += ("SYSTEM と Administrators 以外に許可がある: {0} ({1})" -f $r.IdentityReference.Value, $r.RegistryRights)
        }
    }
    return ,@($problems)
}

# Whether the installer accepts the server address for enrollment (server_is_safe in install.c)
function Test-ServerIsSafe([string]$url, [bool]$allowHttp) {
    if ($url -match '^https://.') { return $true }
    if ($url -notmatch '^http://') { return $false }
    if ($allowHttp) { return $true }
    return ($url -match '^http://(127\.0\.0\.1|localhost)(:|/|$)')
}

# Rights that count as writing (create, delete or change files and folders, change permissions)
$script:WriteMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor
                    0x40000000 -bor 0x10000000

# Checks that no write access is allowed to the SIDs that stand for ordinary users. Returns the list of rules that do allow it.
function Get-UserWritableRules([string]$path) {
    $everyone = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4'   # Everyone / Authenticated Users / Users / INTERACTIVE
    $acl = Get-Acl -LiteralPath $path
    $bad = @()
    foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if ($everyone -notcontains $r.IdentityReference.Value) { continue }
        if (([int64][int]$r.FileSystemRights -band $script:WriteMask) -ne 0) {
            $bad += ("{0}: {1}" -f $r.IdentityReference.Value, $r.FileSystemRights)
        }
    }
    return ,@($bad)
}

# data\ is for SYSTEM and Administrators only, with nothing inherited from the parent (make_data_dir
# in install.c). Returns the list of problems (empty = as expected).
function Get-DataDirAclProblems([string]$path) {
    $allowed = 'S-1-5-18', 'S-1-5-32-544'
    $acl = Get-Acl -LiteralPath $path
    $problems = @()
    if (-not $acl.AreAccessRulesProtected) { $problems += '親フォルダの権限を引き継いでいる (継承が切れていない)' }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) { $problems += '許可が 1 つも無い' }
    foreach ($r in $rules) {
        if ($r.AccessControlType -eq 'Allow' -and $allowed -notcontains $r.IdentityReference.Value) {
            $problems += ("SYSTEM と Administrators 以外に許可がある: {0} ({1})" -f $r.IdentityReference.Value, $r.FileSystemRights)
        }
    }
    foreach ($sid in $allowed) {
        $full = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid -and $_.AccessControlType -eq 'Allow' -and
                                          ([int]$_.FileSystemRights -band 0x1F01FF) -eq 0x1F01FF })
        if ($full.Count -eq 0) { $problems += "フルコントロールが無い: $sid" }
    }
    return ,@($problems)
}

# Whether the installed files are all there with the same contents as the package. Returns the list of problems.
function Get-InstalledFileProblems([string]$packageDir, [string]$installDir) {
    $problems = @()
    $files = 'sheepdog.exe', 'sheepdogw.exe', 'sheepdog-gate-1.dll', 'sheepdog-gate-1-x86.dll', 'rules\sheepdog.rules',
             'driver\sheepdog-sensor.inf', 'driver\sheepdog-sensor.cat', 'driver\sheepdog-sensor.sys'
    foreach ($rel in $files) {
        $src = Join-Path $packageDir $rel
        $dst = Join-Path $installDir $rel
        if (-not (Test-Path -LiteralPath $dst -PathType Leaf)) { $problems += "無い: $rel"; continue }
        if ((Get-Sha256 $src) -ne (Get-Sha256 $dst)) { $problems += "配布物と中身が違う: $rel" }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $installDir 'data') -PathType Container)) { $problems += '無い: data\' }
    return ,@($problems)
}

# Compares the package's SHA256SUMS with the actual files. Returns the list of problems.
function Get-PackageSumProblems([string]$packageDir) {
    $problems = @()
    $sumFile = Join-Path $packageDir 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $sumFile)) { return ,@('SHA256SUMS が無い') }
    $lines = @([IO.File]::ReadAllLines($sumFile, [Text.Encoding]::UTF8) | Where-Object { $_.Trim() })
    foreach ($l in $lines) {
        if ($l -notmatch '^([0-9a-f]{64})  (.+)$') { $problems += "読めない行: $l"; continue }
        $want = $Matches[1]
        $rel = $Matches[2]
        $p = Join-Path $packageDir ($rel.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $problems += "無い: $rel"; continue }
        if ((Get-Sha256 $p) -ne $want) { $problems += "中身が違う: $rel" }
    }
    if ($lines.Count -lt 8) { $problems += "一覧が短い ($($lines.Count) 行)" }
    return ,@($problems)
}

# Reads status.json. $null if it does not exist yet or cannot be read.
function Read-StatusJson([string]$installDir) {
    $p = Join-Path $installDir 'status.json'
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    try { return ([IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json) } catch { return $null }
}

function Get-JsonText($obj, [string]$name) {
    if ($null -eq $obj) { return '' }
    $prop = $obj.PSObject.Properties[$name]
    if ($null -eq $prop -or $null -eq $prop.Value) { return '' }
    return [string]$prop.Value
}

function Get-UnixNow { return [int64]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) }

# sheepdog processes running from the installed folder
function Get-InstalledProcesses {
    $prefix = $script:InstallDir.TrimEnd('\') + '\'
    return ,@(Get-CimInstance Win32_Process -Filter "Name='sheepdog.exe' OR Name='sheepdogw.exe'" -ErrorAction SilentlyContinue |
              Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
}

# Whether this run has a desktop that a person is using (Explorer runs in the same session).
# setup starts the tray only when there is a desktop (start_tray_installed in setup.c. When a
# deployment tool runs it as SYSTEM, for example, it does not; the tray appears at the next sign-in).
function Test-InteractiveDesktop {
    if (-not [Environment]::UserInteractive) { return $false }
    try {
        $session = (Get-Process -Id $PID).SessionId
        if ($session -eq 0) { return $false }
        return (@(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session }).Count -gt 0)
    } catch { return $false }
}

# Number of trays (sheepdogw.exe) running from the installed folder
function Get-InstalledTrayCount {
    $procs = Get-InstalledProcesses    # do not pipe directly (the function returns the array as a single value)
    return @($procs | Where-Object { $_.Name -eq 'sheepdogw.exe' }).Count
}

# Paths scheduled for deletion at the next restart (MOVEFILE_DELAY_UNTIL_REBOOT of MoveFileEx)
function Get-PendingDeletes {
    $v = $null
    try { $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop).PendingFileRenameOperations } catch { }
    if (-not $v) { return ,@() }
    return ,@($v | Where-Object { $_ } | ForEach-Object { $_ -replace '^\\\?\?\\', '' })
}

# Process ID of the service. 0 if it is not running.
function Get-ServicePid([string]$name) {
    try {
        $s = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
        if ($s -and $s.ProcessId) { return [int]$s.ProcessId }
    } catch { }
    return 0
}

# Fingerprint of the registration data: the server address and the SHA-256 of the key. The key itself is never exposed.
function Get-RegistrationFingerprint {
    $server = ''
    $keyHash = ''
    try {
        $p = Get-ItemProperty -LiteralPath $script:StateKey -ErrorAction Stop
        if ($p.PSObject.Properties['ServerUrl']) { $server = [string]$p.ServerUrl }
    } catch { }
    try {
        $sp = Get-ItemProperty -LiteralPath $script:SecretKey -ErrorAction Stop
        if ($sp.PSObject.Properties['AgentKey']) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $keyHash = ([BitConverter]::ToString($sha.ComputeHash([byte[]]@($sp.AgentKey))) -replace '-', '').ToLowerInvariant() }
            finally { $sha.Dispose() }
        }
    } catch { }
    return [pscustomobject]@{ Server = $server; KeyHash = $keyHash }
}

# Files in the folder and below it whose names contain $mark
function Get-MarkedFiles([string]$dir, [string]$mark) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return ,@() }
    return ,@(Get-ChildItem -LiteralPath $dir -Recurse -File -Force -ErrorAction SilentlyContinue |
              Where-Object { $_.Name.Contains($mark) } | ForEach-Object { $_.FullName })
}

# Lines in the setup log that mean a failure ("COULD NOT RESTORE" and "... failed ..." from install.c)
function Get-SetupLogProblems([string[]]$lines) {
    return ,@($lines | Where-Object { $_ -and ($_ -cmatch 'COULD NOT RESTORE' -or $_ -match '\bfailed\b') } | Select-Object -Unique)
}

# ============================================================ A Prerequisites

function Invoke-Preflight {
    Start-Phase 'A 前提'
    $script:Elevated = Test-Elevated

    Check '管理者として実行している' {
        if ($script:Elevated) { Ok '管理者として実行している' '' }
        elseif ($script:DryRun) { Skip '管理者として実行している' '昇格していない (空実行なので続ける)' }
        else { Ng '管理者として実行している' '管理者の PowerShell で流してください (スタートを右クリック →「ターミナル (管理者)」)' }
    }

    Check '64 ビット (x64) の Windows' {
        $arch = $env:PROCESSOR_ARCHITECTURE
        if ($arch -eq 'AMD64') { Ok '64 ビット (x64) の Windows' ([Environment]::OSVersion.VersionString) }
        else { Ng '64 ビット (x64) の Windows' "この PC は $arch。署名済みのドライバは x64 用だけ" }
    }

    if ($TestSignedDriver) {
        Check '仮想マシンである (-TestSignedDriver)' {
            $cs = Get-CimInstance Win32_ComputerSystem
            $isVm = ($cs.Model -match 'Virtual|VMware|KVM|QEMU|VirtualBox|HVM') -or
                    ($cs.Manufacturer -match 'QEMU|VMware|innotek|Xen|Parallels')
            if ($isVm) { Ok '仮想マシンである (-TestSignedDriver)' "$($cs.Manufacturer) $($cs.Model)" }
            else {
                Ng '仮想マシンである (-TestSignedDriver)' ("この PC ($($cs.Manufacturer) $($cs.Model)) は仮想マシンではないようだ。" +
                    'テスト用の署名のドライバは、仮想マシンでだけ使う')
            }
        }
    }

    Check '配布物がそろっている' {
        if (-not $script:PackageDir -or -not (Test-Path -LiteralPath $script:PackageDir -PathType Container)) {
            Ng '配布物がそろっている' "配布物のフォルダが無い。先に scripts\make-release.ps1 を流す ($($script:PackageDir))"
            return
        }
        $missing = @('sheepdog.exe', 'sheepdogw.exe', 'sheepdog-gate-1.dll', 'sheepdog-gate-1-x86.dll', 'rules\sheepdog.rules', 'driver\sheepdog-sensor.inf',
                     'driver\sheepdog-sensor.cat', 'driver\sheepdog-sensor.sys') |
                   Where-Object { -not (Test-Path -LiteralPath (Join-Path $script:PackageDir $_) -PathType Leaf) }
        if (@($missing).Count) { Ng '配布物がそろっている' ("無い: " + (@($missing) -join ', ')); return }
        $script:PackageVersion = (Get-Item -LiteralPath (Join-Path $script:PackageDir 'sheepdog.exe')).VersionInfo.ProductVersion
        Ok '配布物がそろっている' "$($script:PackageDir) (版 $($script:PackageVersion))"
        $script:PackageOk = $true
    }

    if ($script:PackageOk) {
        Check '配布物が SHA256SUMS と合っている' {
            $problems = Get-PackageSumProblems $script:PackageDir
            if ($problems.Count) { Ng '配布物が SHA256SUMS と合っている' ($problems -join ' / ') }
            else { Ok '配布物が SHA256SUMS と合っている' '' }
        }
        Check 'ドライバの署名が有効 (.cat と .sys)' {
            $cat = Get-AuthenticodeSignature -LiteralPath (Join-Path $script:PackageDir 'driver\sheepdog-sensor.cat')
            $sys = Get-AuthenticodeSignature -LiteralPath (Join-Path $script:PackageDir 'driver\sheepdog-sensor.sys')
            $catBy = ''
            if ($cat.SignerCertificate) { $catBy = $cat.SignerCertificate.Subject }
            if ($cat.Status -ne 'Valid' -or $sys.Status -ne 'Valid') {
                $hint = ''
                if ($TestSignedDriver) { $hint = '。テスト用の証明書を、この仮想マシンに入れてあるか (vm-together.ps1 -Phase Trust)' }
                Ng 'ドライバの署名が有効 (.cat と .sys)' ".cat = $($cat.Status)、.sys = $($sys.Status)$hint"
            } elseif ($TestSignedDriver -and $catBy -match 'Microsoft Windows Hardware Compatibility Publisher') {
                Ng 'ドライバの署名が有効 (.cat と .sys)' 'この配布物のドライバは Microsoft の署名。-TestSignedDriver を外して流す'
            } elseif ($TestSignedDriver) {
                Warn 'ドライバの署名が有効 (.cat と .sys)' "テスト用の署名 ($catBy)。Microsoft の署名で読めることは、この回では確かめられない"
            } elseif ($catBy -notmatch 'Microsoft Windows Hardware Compatibility Publisher') {
                Ng 'ドライバの署名が有効 (.cat と .sys)' ".cat が Microsoft の署名ではない: $catBy"
            } else { Ok 'ドライバの署名が有効 (.cat と .sys)' '.cat は Microsoft Windows Hardware Compatibility Publisher' }
        }
        Check 'ドライバの版 (参考)' {
            $inf = [IO.File]::ReadAllText((Join-Path $script:PackageDir 'driver\sheepdog-sensor.inf'))
            $ver = '(読めない)'
            if ($inf -match '(?m)^\s*DriverVer\s*=\s*(\S+)') { $ver = $Matches[1] }
            # the same as $OldDriverVers in make-release.ps1
            if ($ver -eq '12/06/2026,1.0.0.0') {
                Warn 'ドライバの版 (参考)' ("DriverVer $ver。古い版なので配らない (配るのは 1.1.0.0 から)。" +
                    '取り外しても再起動までメモリに残る')
            } else { Info 'ドライバの版 (参考)' "DriverVer $ver" }
        }
        Check 'exe の署名' {
            $bad = @()
            $subject = ''
            foreach ($n in 'sheepdog.exe', 'sheepdogw.exe') {
                $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $script:PackageDir $n)
                if ($s.Status -ne 'Valid') { $bad += "$n = $($s.Status)" } else { $subject = $s.SignerCertificate.Subject }
            }
            if ($bad.Count) { Warn 'exe の署名' (($bad -join '、') + ' (署名前の確認用なら、このままでよい。配布用は署名が要る)') }
            else { Ok 'exe の署名' $subject }
        }
    }

    Check 'テスト署名モードではない' {
        $ci = Get-CodeIntegrity
        $detail = "CodeIntegrityOptions=$($ci.Raw)、起動オプション=[$($ci.BootOptions)]"
        if ($TestSignedDriver) {
            # a driver with a test signature loads only in test signing mode
            if (-not $ci.Known) { Warn 'テスト署名モードが有効 (-TestSignedDriver)' "状態を読めなかった。$detail" }
            elseif ($ci.TestSign) { Ok 'テスト署名モードが有効 (-TestSignedDriver)' $detail }
            else {
                Ng 'テスト署名モードが有効 (-TestSignedDriver)' ("テスト署名モードが無効なので、テスト用の署名のドライバは読み込めない。" +
                    "仮想マシンのセキュア ブートを切り、bcdedit /set testsigning on のあと再起動する。$detail")
            }
        }
        elseif (-not $ci.Known) { Warn 'テスト署名モードではない' "状態を読めなかった。$detail" }
        elseif ($ci.TestSign -or $ci.NoIntegrity) {
            Ng 'テスト署名モードではない' ("テスト署名か、署名の確認なしが有効。これでは本番の署名で読めることを確かめられない。" +
                "bcdedit /set testsigning off と bcdedit /set nointegritychecks off のあと再起動する。$detail")
        }
        elseif (-not $ci.Enabled) { Ng 'テスト署名モードではない' "ドライバの署名の確認が無効になっている。$detail" }
        else {
            Ok 'テスト署名モードではない' $detail
            $script:ProductionSigning = $true
        }
        $hv = 'いいえ'
        if ($ci.Hvci) { $hv = 'はい' }
        Info 'メモリ整合性 (HVCI) が有効か' $hv
    }

    Check 'セキュア ブートの状態 (参考)' {
        if (-not $script:Elevated) { Skip 'セキュア ブートの状態 (参考)' '昇格していないので読めない'; return }
        $sb = $null
        try { $sb = Confirm-SecureBootUEFI } catch { Info 'セキュア ブートの状態 (参考)' "読めない: $($_.Exception.Message)"; return }
        if ($sb) { Info 'セキュア ブートの状態 (参考)' '有効' } else { Info 'セキュア ブートの状態 (参考)' '無効' }
    }

    Check 'この PC に前の sheepdog が残っていない' {
        $sensor = Get-ScState $script:SensorSvc
        $waiting = @()
        foreach ($n in $script:SensorSvc, $script:AgentSvc) {
            $r = Get-SvcReg $n
            if ($r -and $r.DeleteFlag) { $waiting += $n }
        }
        if ($waiting.Count) {
            Ng 'この PC に前の sheepdog が残っていない' ("前の取り外しが終わっていない (削除待ち: $($waiting -join '、'))。" +
                'このままでは入れ直せない (setup は終了コード 15 で止まる)。PC を再起動してから、もう一度流す')
            return
        }
        $found = @()
        if ($sensor.Exists) { $found += "ドライバのサービス $($script:SensorSvc)" }
        if ((Get-ScState $script:AgentSvc).Exists) { $found += "サービス $($script:AgentSvc)" }
        if (Test-Path -LiteralPath $script:InstallDir) { $found += $script:InstallDir }
        if (Test-Path -LiteralPath $script:StateKey) { $found += '登録の情報 (HKLM\SOFTWARE\sheepdog)' }
        if (Test-Path -LiteralPath $script:UninstKey) { $found += 'アンインストール項目' }
        $store = Get-DriverStoreLeftovers
        if ($store.Count) { $found += "ドライバストア ($($store.Count) 件)" }
        $script:HadRegistration = (Test-Path -LiteralPath $script:StateKey)
        if ($found.Count -eq 0) { Ok 'この PC に前の sheepdog が残っていない' ''; return }
        $list = $found -join '、'
        if ($ReplaceExisting) {
            $note = ''
            if ($sensor.Exists) {
                # setup does not replace a driver that is already loaded (it does not stop a running driver).
                # The driver in the package takes effect from the next restart.
                $note = '。ドライバがすでに入っているので、C 段が見るのは「いま読み込まれているドライバ」で、配布物のものとは限らない。' +
                        '配布物のドライバを確かめるには、先に取り外して再起動してから流す'
            }
            Warn 'この PC に前の sheepdog が残っていない' "残っている: $list。-ReplaceExisting なので進める。検証の最後に、登録の情報も含めてすべて消える$note"
        } else {
            Ng 'この PC に前の sheepdog が残っていない' ("残っている: $list。この検証は最後にすべて取り外すので、いまの登録も消える。" +
                'それでよければ -ReplaceExisting を付けて流す')
        }
    }

    Check 'ローカル画面のポートを使っているものが無い' {
        if (-not (Test-LocalPortOpen)) { Ok 'ローカル画面のポートを使っているものが無い' "127.0.0.1:$($script:LocalPort)"; return }
        $owner = ''
        try {
            $conn = @(Get-NetTCPConnection -LocalPort $script:LocalPort -State Listen -ErrorAction Stop)[0]
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($conn.OwningProcess)"
            $owner = "$($proc.Name) (PID $($conn.OwningProcess)) $($proc.ExecutablePath)"
        } catch { }
        if ($owner -match 'sheepdog') {
            Info 'ローカル画面のポートを使っているものが無い' "すでに sheepdog のトレイが動いている: $owner。導入のときに閉じられる"
        } else {
            Ng 'ローカル画面のポートを使っているものが無い' "127.0.0.1:$($script:LocalPort) を別のプログラムが使っている: $owner"
        }
    }

    Check 'サーバのアドレスの形' {
        if ($Server -match '^https?://[A-Za-z0-9.\-]+(:[0-9]+)?(/[A-Za-z0-9._~/\-]*)?$') { Ok 'サーバのアドレスの形' $Server; $script:ServerOk = $true }
        else { Ng 'サーバのアドレスの形' "正しくない: $Server (例: https://console.example.org)" }
    }

    if ($script:ServerOk) {
        Check 'サーバのアドレスが登録に使える (https)' {
            if (Test-ServerIsSafe $Server ([bool]$AllowHttp)) {
                $why = 'https'
                if ($Server -match '^http://') { $why = 'http だが、この PC 自身 (開発用)'; if ($AllowHttp) { $why = 'http (-AllowHttp で許した。検証環境用)' } }
                Ok 'サーバのアドレスが登録に使える (https)' $why
            } else {
                Ng 'サーバのアドレスが登録に使える (https)' ("$Server は https:// ではないので、setup は何も変えずに終了コード 14 で止まる。" +
                    '検証環境で http を使うときだけ -AllowHttp を付ける')
            }
        }
    }

    if ($script:PackageOk) {
        Check '配布物の server.txt (参考)' {
            $st = Join-Path $script:PackageDir 'server.txt'
            if (-not (Test-Path -LiteralPath $st -PathType Leaf)) { Info '配布物の server.txt (参考)' '無い (登録画面でサーバのアドレスを聞く配布物)'; return }
            $first = "$(@([IO.File]::ReadAllLines($st, [Text.Encoding]::UTF8)) | Select-Object -First 1)".Trim()
            if ($first -notmatch '^https?://') { Warn '配布物の server.txt (参考)' "1 行目がアドレスではない: [$first]。setup はこのファイルを使わない" }
            elseif ($first -eq $Server) { Info '配布物の server.txt (参考)' "$first (この検証のサーバと同じ)" }
            else { Info '配布物の server.txt (参考)' "$first。この検証は --server で $Server を渡すので、そちらが使われる" }
        }
    }

    if ($script:ServerOk) {
        Check 'サーバに届く' {
            $code = 0
            $err = ''
            try {
                $req = [Net.HttpWebRequest]::Create($Server)
                $req.Method = 'GET'
                $req.Timeout = 8000
                $req.AllowAutoRedirect = $false
                $resp = $req.GetResponse()
                $code = [int]$resp.StatusCode
                $resp.Close()
            } catch {
                # 404 and 302 also count as "reached": if there is a status code, the server was reached
                $ex = $_.Exception
                while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
                if ($ex -and $ex.Response) { $code = [int]$ex.Response.StatusCode }
                elseif ($ex) { $err = $ex.Message }
                else { $err = $_.Exception.Message }
            }
            if ($code -gt 0) { Ok 'サーバに届く' "$Server → HTTP $code" }
            else {
                $hint = ''
                if ($Server -match '127\.0\.0\.1|localhost') { $hint = ' 開発サーバを先に動かす: python server\dev_server.py' }
                Ng 'サーバに届く' "$Server につながらない: $err.$hint"
            }
        }
    }

    Check '登録コードがある' {
        if ($script:TokenValue) {
            if ($script:TokenValue -match '^[0-9A-Za-z\-]{6,100}$') { Ok '登録コードがある' '(ログには出さない)' }
            else { Ng '登録コードがある' '登録コードの形が正しくない (半角の英数字とハイフン。例: XXXX-XXXX-XXXX)' }
        } elseif ($script:DryRun) {
            Skip '登録コードがある' '空実行なので使わない'
        } elseif ($script:HadRegistration -and $ReplaceExisting) {
            Warn '登録コードがある' '登録コードなし。いまの登録のまま入れ直す (--token を省く)。サーバへの登録そのものは確かめられない'
        } else {
            Ng '登録コードがある' '-Token で登録コードを渡す (管理画面の「パソコン」のページの「登録コードを発行する」で出す)'
        }
    }
}

# ============================================================ B Install

function Invoke-Install {
    Start-Phase 'B 導入'
    $exe = Join-Path $script:PackageDir 'sheepdog.exe'
    $arguments = @('setup', '--quiet', '--server', $Server)
    if ($AllowHttp) { $arguments += '--allow-http' }
    if ($script:TokenValue) { $arguments += @('--token', $script:TokenValue) }
    Write-Log ("  実行: `"$exe`" " + ($arguments -join ' '))
    Check '画面なしの導入 (setup --quiet) が成功する' {
        $started = Get-Date
        $r = Invoke-Agent $exe $arguments 300
        $secs = [int]((Get-Date) - $started).TotalSeconds
        if ($r.TimedOut) { Ng '画面なしの導入 (setup --quiet) が成功する' '5 分たっても終わらないので止めた' }
        elseif ($r.ExitCode -eq 0) { Ok '画面なしの導入 (setup --quiet) が成功する' "終了コード 0、$secs 秒" }
        else {
            Ng '画面なしの導入 (setup --quiet) が成功する' "終了コード $($r.ExitCode): $(Get-SetupExitText $r.ExitCode)"
            if ($r.ExitCode -in 1, 2, 3, 12, 13, 14, 15) {
                Info '導入は何も変えずに止まったはず' '登録より前で止まる終了コード。C の確認は NG が並ぶが、D と E で「何も残っていない」ことを確かめる'
            }
        }
        Check 'ドライバを入れたと導入の記録にある' {
            $line = @($r.Lines | Where-Object { $_ -match 'setup: installed\. kernel sensor=(.+?), service=(.+)$' } | Select-Object -Last 1)
            if ($line.Count -eq 0) { Warn 'ドライバを入れたと導入の記録にある' '導入の記録に結果の行が無い'; return }
            if ($line[0] -match 'kernel sensor=loaded') { Ok 'ドライバを入れたと導入の記録にある' ($line[0] -replace '^\[[^\]]*\]\s*', '') }
            else { Ng 'ドライバを入れたと導入の記録にある' ($line[0] -replace '^\[[^\]]*\]\s*', '') }
        }
    }
}

# ============================================================ C After install

function Invoke-PostInstallChecks {
    Start-Phase 'C 導入後の確認'
    $dir = $script:InstallDir

    Check 'ファイルの配置' {
        $problems = Get-InstalledFileProblems $script:PackageDir $dir
        if ($problems.Count) { Ng 'ファイルの配置' ($problems -join ' / ') }
        else { Ok 'ファイルの配置' "$dir に exe 2 本、rules、driver 3 ファイル、data\ がある (中身は配布物と同じ)" }
    }

    Check 'ACL: 入れた先を一般の利用者が書き換えられない' {
        if (-not (Test-Path -LiteralPath $dir)) { Ng 'ACL: 入れた先を一般の利用者が書き換えられない' 'フォルダが無い'; return }
        $bad = @()
        foreach ($rel in '', 'sheepdog.exe', 'sheepdogw.exe', 'rules', 'rules\sheepdog.rules', 'driver') {
            $p = $dir
            if ($rel) { $p = Join-Path $dir $rel }
            if (-not (Test-Path -LiteralPath $p)) { continue }
            foreach ($r in (Get-UserWritableRules $p)) { $bad += "$rel [$r]" }
        }
        if ($bad.Count) { Ng 'ACL: 入れた先を一般の利用者が書き換えられない' ($bad -join ' / ') }
        else { Ok 'ACL: 入れた先を一般の利用者が書き換えられない' 'Users / Authenticated Users / Everyone に書き込みの許可なし' }
    }

    Check 'ACL: data\ は SYSTEM と Administrators だけ' {
        $data = Join-Path $dir 'data'
        if (-not (Test-Path -LiteralPath $data)) { Ng 'ACL: data\ は SYSTEM と Administrators だけ' 'data\ が無い'; return }
        $problems = Get-DataDirAclProblems $data
        if ($problems.Count) { Ng 'ACL: data\ は SYSTEM と Administrators だけ' ($problems -join ' / ') }
        else { Ok 'ACL: data\ は SYSTEM と Administrators だけ' (Get-Acl -LiteralPath $data).Sddl }
    }

    Check 'サービス sheepdog が動いている' {
        $st = Get-ScState $script:AgentSvc
        $reg = Get-SvcReg $script:AgentSvc
        if (-not $st.Exists -or -not $reg) { Ng 'サービス sheepdog が動いている' 'サービスが無い'; return }
        $want = '"' + (Join-Path $dir 'sheepdog.exe') + '"'
        $problems = @()
        if ($st.State -ne 4) { $problems += "状態が RUNNING ではない (STATE=$($st.State))" }
        if ($reg.Start -ne 2) { $problems += "自動起動になっていない (Start=$($reg.Start))" }
        if ($reg.ImagePath -ne $want) { $problems += "実行ファイルの指定が違う: $($reg.ImagePath) (期待: $want)" }
        if ($reg.ObjectName -ne 'LocalSystem') { $problems += "実行アカウントが LocalSystem ではない: $($reg.ObjectName)" }
        if ($problems.Count) { Ng 'サービス sheepdog が動いている' ($problems -join ' / ') }
        else { Ok 'サービス sheepdog が動いている' "RUNNING、自動起動、$($reg.ImagePath)" }
    }

    Check 'ドライバが読み込まれている (fltmc)' {
        $lines = @(Invoke-Native "$env:windir\System32\fltmc.exe" @('filters'))
        if ($LASTEXITCODE -ne 0) { Ng 'ドライバが読み込まれている (fltmc)' ("fltmc filters が失敗: " + ($lines -join ' ')); return }
        $alt = Find-FilterAltitude $lines
        if (-not $alt) { Ng 'ドライバが読み込まれている (fltmc)' "fltmc filters に $($script:SensorSvc) が無い"; return }
        if ($alt -ne $script:Altitude) { Ng 'ドライバが読み込まれている (fltmc)' "高度が $alt (期待: $($script:Altitude))"; return }
        $inst = @(Invoke-Native "$env:windir\System32\fltmc.exe" @('instances', '-f', $script:SensorSvc) | Where-Object { $_ -match [regex]::Escape($script:Altitude) })
        Ok 'ドライバが読み込まれている (fltmc)' "$($script:SensorSvc)、高度 $alt、つながっているボリューム $($inst.Count) 個"
    }

    Check 'ドライバのサービスが動いている' {
        $st = Get-ScState $script:SensorSvc
        if (-not $st.Exists) { Ng 'ドライバのサービスが動いている' "$($script:SensorSvc) が無い" }
        elseif ($st.State -ne 4) { Ng 'ドライバのサービスが動いている' "STATE=$($st.State) (RUNNING ではない)" }
        else {
            $store = Get-DriverStoreLeftovers
            Ok 'ドライバのサービスが動いている' "RUNNING、ドライバストア: $((@($store | ForEach-Object { Split-Path -Leaf $_ })) -join ', ')"
        }
    }

    Check 'ドライバストアの一式が、配布物の版の 1 つだけ' { Test-SensorStore 'ドライバストアの一式が、配布物の版の 1 つだけ' }

    Check 'テスト署名なしでドライバが読めた' {
        if ($TestSignedDriver) {
            Info 'テスト署名なしでドライバが読めた' '確かめていない (-TestSignedDriver: テスト用の署名のドライバを、テスト署名モードで読む回)'
            return
        }
        $st = Get-ScState $script:SensorSvc
        $ci = Get-CodeIntegrity
        if ($st.Exists -and $st.State -eq 4 -and $ci.Known -and $ci.Enabled -and -not $ci.TestSign -and -not $ci.NoIntegrity) {
            Ok 'テスト署名なしでドライバが読めた' "署名の確認が有効 ($($ci.Raw))、テスト署名モードではない状態で読み込まれている"
        } else {
            Ng 'テスト署名なしでドライバが読めた' "ドライバ STATE=$($st.State)、CodeIntegrityOptions=$($ci.Raw)、起動オプション=[$($ci.BootOptions)]"
        }
    }

    Check 'status.json: 見守りの方式が kernel' {
        $sensor = ''
        $alive = ''
        for ($i = 0; $i -lt 40; $i++) {
            $j = Read-StatusJson $dir
            $sensor = Get-JsonText $j 'sensor'
            $alive = Get-JsonText $j 'alive_at'
            if ($sensor -eq 'kernel') { break }
            Start-Sleep -Seconds 1
        }
        if ($sensor -ne 'kernel') {
            Ng 'status.json: 見守りの方式が kernel' "sensor = '$sensor' (40 秒待った)。'sysmon' や 'none' はドライバを使えていない"
            return
        }
        $age = -1
        if ($alive -match '^\d+$') { $age = (Get-UnixNow) - [int64]$alive }
        if ($age -lt 0 -or $age -gt 150) { Ng 'status.json: 見守りの方式が kernel' "sensor = kernel だが、動いている印 (alive_at) が古い ($age 秒前)" }
        else { Ok 'status.json: 見守りの方式が kernel' "sensor = kernel、alive_at は $age 秒前" }
    }

    Check 'status.json: サーバとやりとりできている' {
        $ok = ''
        $auth = ''
        for ($i = 0; $i -lt 90; $i++) {
            $j = Read-StatusJson $dir
            $ok = Get-JsonText $j 'server_ok'
            $auth = Get-JsonText $j 'auth'
            if ($ok -match '^\d+$' -and [int64]$ok -gt 0) { break }
            if ($auth -eq 'rejected') { break }
            Start-Sleep -Seconds 1
        }
        if ($auth -eq 'rejected') { Ng 'status.json: サーバとやりとりできている' 'サーバがこの PC の鍵を受け付けない (auth = rejected)' }
        elseif ($ok -match '^\d+$' -and [int64]$ok -gt 0) {
            Ok 'status.json: サーバとやりとりできている' ("最後の連絡は $((Get-UnixNow) - [int64]$ok) 秒前、担当者の名前は " +
                $(if (Get-JsonText (Read-StatusJson $dir) 'contact_name') { '届いている' } else { '未設定 (管理画面で入れると出る)' }))
        } else { Ng 'status.json: サーバとやりとりできている' '90 秒待っても、サーバからの返事の記録 (server_ok) が無い' }
    }

    Check 'status.json を一般の利用者が読める・書けない' {
        $p = Join-Path $dir 'status.json'
        if (-not (Test-Path -LiteralPath $p)) { Ng 'status.json を一般の利用者が読める・書けない' 'status.json が無い'; return }
        $acl = Get-Acl -LiteralPath $p
        $canRead = $false
        $users = @('S-1-5-32-545', 'S-1-5-11', 'S-1-1-0')   # Users / Authenticated Users / Everyone
        foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($r.AccessControlType -ne 'Allow') { continue }
            if ($users -notcontains $r.IdentityReference.Value) { continue }
            # 0x1 = read the contents, 0x80000000 = GENERIC_READ
            if (([int64][int]$r.FileSystemRights -band 0x80000001) -ne 0) { $canRead = $true }
        }
        $bad = Get-UserWritableRules $p
        if (-not $canRead) { Ng 'status.json を一般の利用者が読める・書けない' 'Users に読み取りの許可が無い (トレイが状態を読めない)' }
        elseif ($bad.Count) { Ng 'status.json を一般の利用者が読める・書けない' ("書き込みの許可がある: " + ($bad -join ' / ')) }
        else { Ok 'status.json を一般の利用者が読める・書けない' '' }
    }

    Check 'アンインストール項目' {
        if (-not (Test-Path -LiteralPath $script:UninstKey)) { Ng 'アンインストール項目' '登録されていない'; return }
        $u = Get-ItemProperty -LiteralPath $script:UninstKey
        $problems = @()
        $val = { param($n) if ($u.PSObject.Properties[$n]) { [string]$u.$n } else { '(無い)' } }
        # "Apps & features" calls the one with windows (confirmation and elevation); scripts use the one without
        $wantCmd   = '"' + (Join-Path $dir 'sheepdogw.exe') + '" uninstall'
        $wantQuiet = '"' + (Join-Path $dir 'sheepdog.exe') + '" uninstall --quiet'
        if ((& $val 'DisplayName') -ne 'sheepdog') { $problems += "DisplayName = $(& $val 'DisplayName')" }
        if ((& $val 'DisplayVersion') -ne $script:PackageVersion) { $problems += "DisplayVersion = $(& $val 'DisplayVersion') (配布物は $($script:PackageVersion))" }
        if ((& $val 'Publisher') -ne 'PAPS, N.P.O.') { $problems += "Publisher = $(& $val 'Publisher')" }
        if ((& $val 'UninstallString') -ne $wantCmd) { $problems += "UninstallString = $(& $val 'UninstallString') (期待: $wantCmd)" }
        if ((& $val 'QuietUninstallString') -ne $wantQuiet) { $problems += "QuietUninstallString = $(& $val 'QuietUninstallString') (期待: $wantQuiet)" }
        if ((& $val 'InstallLocation') -ne $dir) { $problems += "InstallLocation = $(& $val 'InstallLocation')" }
        if ((& $val 'DisplayIcon') -ne (Join-Path $dir 'sheepdogw.exe')) { $problems += "DisplayIcon = $(& $val 'DisplayIcon')" }
        if ($problems.Count) { Ng 'アンインストール項目' ($problems -join ' / ') }
        else { Ok 'アンインストール項目' "sheepdog $(& $val 'DisplayVersion')、$(& $val 'Publisher')、取り外しは sheepdogw.exe uninstall" }
    }

    Check '登録の情報: サーバのアドレス' {
        if (-not (Test-Path -LiteralPath $script:StateKey)) { Ng '登録の情報: サーバのアドレス' 'HKLM\SOFTWARE\sheepdog が無い (登録されていない)'; return }
        $p = Get-ItemProperty -LiteralPath $script:StateKey
        $url = ''
        if ($p.PSObject.Properties['ServerUrl']) { $url = [string]$p.ServerUrl }
        if (-not $url) { Ng '登録の情報: サーバのアドレス' 'ServerUrl が無い' }
        elseif (-not $script:TokenValue) { Info '登録の情報: サーバのアドレス' "$url (登録コードなしで入れ直したので、前の登録のまま)" }
        elseif ($url.TrimEnd('/') -ne $Server.TrimEnd('/')) { Ng '登録の情報: サーバのアドレス' "ServerUrl = $url (渡したのは $Server)" }
        else { Ok '登録の情報: サーバのアドレス' $url }
    }

    Check '登録の情報: 鍵は SYSTEM と Administrators だけが読める' {
        $name = '登録の情報: 鍵は SYSTEM と Administrators だけが読める'
        if (-not (Test-Path -LiteralPath $script:StateKey)) { Ng $name '登録の情報が無い'; return }
        $problems = @()
        # old versions kept the key next to ServerUrl (where anyone can read it)
        if ((Get-ItemProperty -LiteralPath $script:StateKey).PSObject.Properties['AgentKey']) {
            $problems += 'HKLM\SOFTWARE\sheepdog の直下に AgentKey が残っている (一般の利用者が読める)'
        }
        if (-not (Test-Path -LiteralPath $script:SecretKey)) { $problems += 'secret のキーが無い (鍵が保存されていない)' }
        else {
            $sp = Get-ItemProperty -LiteralPath $script:SecretKey
            if (-not $sp.PSObject.Properties['AgentKey']) { $problems += 'secret\AgentKey が無い' }
            elseif (@($sp.AgentKey).Count -lt 16) { $problems += 'secret\AgentKey が短すぎる' }
            # Do not wrap in @( ): Get-KeyAclProblems returns the array as a single value, so when wrapped,
            # "no problems" (an empty array) counts as one element and even a correct key becomes NG.
            $problems += Get-KeyAclProblems (Get-RegKeyAcl $script:SecretKey)
        }
        if ($problems.Count) { Ng $name ($problems -join ' / ') }
        else { Ok $name ((Get-RegKeyAcl $script:SecretKey).Sddl -replace '^.*?(D:)', '$1') }
    }

    Check 'ログインのときにトレイが始まる (Run キー)' {
        $v = (Get-ItemProperty -LiteralPath $script:RunKey).PSObject.Properties[$script:RunValue]
        $want = '"' + (Join-Path $dir 'sheepdogw.exe') + '" tray'
        if (-not $v) { Ng 'ログインのときにトレイが始まる (Run キー)' "$($script:RunValue) が無い" }
        elseif ($v.Value -ne $want) { Ng 'ログインのときにトレイが始まる (Run キー)' "値が違う: $($v.Value) (期待: $want)" }
        else { Ok 'ログインのときにトレイが始まる (Run キー)' $v.Value }
    }

    Check '導入のあと、トレイが始まっている' {
        # The install without windows also starts the tray if there is a desktop (run_setup_quiet in setup.c).
        $name = '導入のあと、トレイが始まっている'
        $n = 0
        for ($i = 0; $i -lt 10; $i++) { $n = Get-InstalledTrayCount; if ($n -gt 0) { break }; Start-Sleep -Seconds 1 }
        if ($n -gt 0) { Ok $name "sheepdogw.exe が $n 個" }
        elseif (Test-InteractiveDesktop) { Ng $name '10 秒待っても、入れた先の sheepdogw.exe が動いていない (デスクトップから流したので、setup が起こすはず)' }
        else { Info $name 'デスクトップの無い実行なので、setup は起こさない (次のサインインで始まる)' }
    }

    Check 'ローカル画面が応える' {
        # If the tray is not running, start it the same way setup does (through Explorer = not elevated)
        # and check the page.
        $tray = Join-Path $dir 'sheepdogw.exe'
        if (-not (Test-LocalPortOpen)) {
            if (-not (Test-Path -LiteralPath $tray)) { Ng 'ローカル画面が応える' 'sheepdogw.exe が無いのでトレイを始められない'; return }
            # Without a desktop it does not start through Explorer either. Report "not checked", not NG.
            if (-not (Test-InteractiveDesktop)) { Warn 'ローカル画面が応える' '確かめていない: デスクトップの無い実行 (PowerShell Direct、SYSTEM で流す配布ツールなど) では、トレイを始められない。トレイとローカル画面は、次のサインインで始まる'; return }
            Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') -ArgumentList ('"' + $tray + '"')
            for ($i = 0; $i -lt 20 -and -not (Test-LocalPortOpen); $i++) { Start-Sleep -Seconds 1 }
        }
        if (-not (Test-LocalPortOpen)) { Ng 'ローカル画面が応える' "トレイを始めたが、127.0.0.1:$($script:LocalPort) が 20 秒たっても開かない"; return }
        $page = Invoke-LocalHttp '/' "127.0.0.1:$($script:LocalPort)"
        if (-not $page) { Ng 'ローカル画面が応える' '返事が無い'; return }
        if ($page.Status -ne 200 -or $page.Body -notmatch '<title>sheepdog</title>') {
            Ng 'ローカル画面が応える' "HTTP $($page.Status)、sheepdog の画面ではない"; return
        }
        # The page's script builds the contents from /api/state (JSON). Read the same thing.
        $state = Get-LocalState
        if (-not $state) { Ng 'ローカル画面が応える' '画面は返るが、状態 (/api/state) が JSON で返らない'; return }
        $states = @{ ok = 'このパソコンは守られています'; attention = '不審な動きを見つけました'; isolated = 'ネットワークから切り離しています'
                     stopped = '見守りが止まっています'; not_enrolled = 'まだ登録されていません' }
        $text = '(状態が分からない: ' + $state.kind + ')'
        if ($states.ContainsKey([string]$state.kind)) { $text = $states[[string]$state.kind] }
        if ($state.kind -eq 'ok') { Ok 'ローカル画面が応える' "HTTP 200、「$text」" }
        elseif ($state.kind -eq 'attention') { Warn 'ローカル画面が応える' "HTTP 200、「$text」(検証の間に検知が出た。data\alerts.jsonl と管理画面を確かめる)" }
        else { Ng 'ローカル画面が応える' "HTTP 200 だが、画面は「$text」" }

        Check 'ローカル画面: 画面のファイルがそろっている' {
            $missing = @('/app.css', '/view.js', '/app.js', '/lang.js' | Where-Object {
                $f = Invoke-LocalHttp $_ "127.0.0.1:$($script:LocalPort)"
                -not $f -or $f.Status -ne 200 -or $f.Body.Length -lt 1000 })
            if ($missing.Count) { Ng 'ローカル画面: 画面のファイルがそろっている' ("返らない: " + ($missing -join ', ')) }
            elseif ($page.Headers -notmatch "script-src 'self'" -or $page.Headers -match 'unsafe-inline') {
                Ng 'ローカル画面: 画面のファイルがそろっている' '応答のヘッダーが、画面に書き込まれたスクリプトを止める指定になっていない'
            } else { Ok 'ローカル画面: 画面のファイルがそろっている' 'app.css、view.js、app.js、lang.js' }
        }
        Check 'ローカル画面: 見守りの方式が「専用ドライバ」' {
            if ($state.sensor -eq 'kernel') { Ok 'ローカル画面: 見守りの方式が「専用ドライバ」' '' }
            else { Ng 'ローカル画面: 見守りの方式が「専用ドライバ」' "状態の sensor が「$($state.sensor)」(「くわしい情報」に専用ドライバと出ない)" }
        }
        Check 'ローカル画面: 版が配布物と同じ' {
            if ($state.v) {
                if ($state.v -eq $script:PackageVersion) { Ok 'ローカル画面: 版が配布物と同じ' $state.v }
                else { Ng 'ローカル画面: 版が配布物と同じ' "画面は $($state.v)、配布物は $($script:PackageVersion)" }
            } else { Ng 'ローカル画面: 版が配布物と同じ' '画面に版が出ていない' }
        }
        Check 'ローカル画面: よその名前での読み取りを断る' {
            $evil = Invoke-LocalHttp '/' 'attacker.example'
            if ($evil -and $evil.Status -eq 403) { Ok 'ローカル画面: よその名前での読み取りを断る' 'Host が違う要求に 403' }
            elseif ($evil) { Ng 'ローカル画面: よその名前での読み取りを断る' "Host: attacker.example に HTTP $($evil.Status) を返した" }
            else { Ng 'ローカル画面: よその名前での読み取りを断る' '返事が無い' }
        }
        Check 'ローカル画面: よその名前では状態も読めない' {
            $evil = Invoke-LocalHttp '/api/state' 'attacker.example'
            if ($evil -and $evil.Status -eq 403) { Ok 'ローカル画面: よその名前では状態も読めない' 'Host が違う要求に 403' }
            elseif ($evil) { Ng 'ローカル画面: よその名前では状態も読めない' "Host: attacker.example に HTTP $($evil.Status) を返した" }
            else { Ng 'ローカル画面: よその名前では状態も読めない' '返事が無い' }
        }
        Check 'ローカル画面: 2 秒ごとの問い合わせ (/api/live)' {
            $s = Invoke-LocalHttp '/api/live' "127.0.0.1:$($script:LocalPort)"
            $live = $null
            if ($s -and $s.Status -eq 200) { try { $live = $s.Body | ConvertFrom-Json } catch { } }
            if ($live -and $live.sig -and $live.sig -eq $state.sig) { Ok 'ローカル画面: 2 秒ごとの問い合わせ (/api/live)' '' }
            elseif ($live -and $live.sig) { Warn 'ローカル画面: 2 秒ごとの問い合わせ (/api/live)' '返るが、合図が /api/state と違う (あいだに状態が変わった)' }
            else { Ng 'ローカル画面: 2 秒ごとの問い合わせ (/api/live)' '200 の JSON で返らない' }
        }
    }
}

# ============================================================ C2 Reinstall

# Installs the same package again while the service and the tray are running. This goes through the
# part of the installer that breaks most easily (replacing an exe that is running).
function Invoke-Reinstall {
    Start-Phase 'C2 入れ直し'
    $dir = $script:InstallDir

    $st = Get-ScState $script:AgentSvc
    if ($st.State -ne 4) {
        Skip '入れ直し' "サービス $($script:AgentSvc) が動いていない (STATE=$($st.State))。導入の NG を先に直す"
        return
    }
    $pidBefore = Get-ServicePid $script:AgentSvc
    $regBefore = Get-RegistrationFingerprint
    $trayBefore = Get-InstalledTrayCount
    $logStart = Get-FileLength $script:SetupLog
    $startedUnix = Get-UnixNow
    Write-Log "  入れ直しの前: サービスの PID $pidBefore、トレイ $trayBefore 個、登録の情報 $(if ($regBefore.KeyHash) { 'あり' } else { 'なし' })"

    # Pass no server and no registration code. On an enrolled PC the current enrollment is used as is (install.c).
    $exe = Join-Path $script:PackageDir 'sheepdog.exe'
    $arguments = @('setup', '--quiet')
    Write-Log ("  実行: `"$exe`" " + ($arguments -join ' '))
    $started = Get-Date
    $r = Invoke-Agent $exe $arguments 300
    $secs = [int]((Get-Date) - $started).TotalSeconds

    $name = '入れ直し (setup --quiet) が成功する'
    if ($r.TimedOut) { Ng $name '5 分たっても終わらないので止めた' }
    elseif ($r.ExitCode -eq 0) { Ok $name "終了コード 0、$secs 秒" }
    else { Ng $name "終了コード $($r.ExitCode): $(Get-SetupExitText $r.ExitCode)" }

    Check '入れ直しの記録: ドライバとサービス' {
        $name = '入れ直しの記録: ドライバとサービス'
        $line = @($r.Lines | Where-Object { $_ -match 'setup: installed\. kernel sensor=(.+?), service=(.+)$' } | Select-Object -Last 1)
        if ($line.Count -eq 0) { Warn $name '導入の記録に結果の行が無い'; return }
        $text = $line[0] -replace '^\[[^\]]*\]\s*', ''
        if ($line[0] -match 'kernel sensor=loaded, service=running') { Ok $name $text } else { Ng $name $text }
    }

    Check '入れ直しのあと: サービスが起こし直されている' {
        $name = '入れ直しのあと: サービスが起こし直されている'
        $now = Get-ScState $script:AgentSvc
        for ($i = 0; $i -lt 30 -and $now.State -ne 4; $i++) { Start-Sleep -Seconds 1; $now = Get-ScState $script:AgentSvc }
        if ($now.State -ne 4) { Ng $name "30 秒待っても RUNNING に戻らない (STATE=$($now.State))"; return }
        $pidAfter = Get-ServicePid $script:AgentSvc
        if ($pidAfter -eq 0) { Ng $name 'RUNNING だが、プロセスの番号が取れない' }
        elseif ($pidBefore -eq 0) { Warn $name "RUNNING (PID $pidAfter)。入れ直しの前の PID が取れなかったので、起こし直したかは分からない" }
        elseif ($pidAfter -eq $pidBefore) { Ng $name "RUNNING だが、PID が入れ直しの前と同じ ($pidAfter)。古いプロセスが動き続けている" }
        else { Ok $name "RUNNING、PID $pidBefore → $pidAfter" }
    }

    Check '入れ直しのあと: ドライバが読み込まれたまま' {
        $name = '入れ直しのあと: ドライバが読み込まれたまま'
        $lines = @(Invoke-Native "$env:windir\System32\fltmc.exe" @('filters'))
        if ($LASTEXITCODE -ne 0) { Ng $name ("fltmc filters が失敗: " + ($lines -join ' ')); return }
        $alt = Find-FilterAltitude $lines
        if ($alt -eq $script:Altitude) { Ok $name "$($script:SensorSvc)、高度 $alt" }
        elseif ($alt) { Ng $name "高度が $alt (期待: $($script:Altitude))" }
        else { Ng $name "fltmc filters に $($script:SensorSvc) が無い" }
    }

    Check '入れ直しのあと: ドライバストアの一式が、配布物の版の 1 つだけ' { Test-SensorStore '入れ直しのあと: ドライバストアの一式が、配布物の版の 1 つだけ' }

    Check '入れ直しのあと: status.json が新しく、見守りの方式が kernel' {
        $name = '入れ直しのあと: status.json が新しく、見守りの方式が kernel'
        $sensor = ''
        $alive = ''
        for ($i = 0; $i -lt 90; $i++) {
            $j = Read-StatusJson $dir
            $sensor = Get-JsonText $j 'sensor'
            $alive = Get-JsonText $j 'alive_at'
            if ($sensor -eq 'kernel' -and $alive -match '^\d+$' -and [int64]$alive -ge ($startedUnix - 2)) { break }
            Start-Sleep -Seconds 1
        }
        if ($alive -notmatch '^\d+$') { Ng $name "status.json に動いている印 (alive_at) が無い (sensor = '$sensor')"; return }
        if ([int64]$alive -lt ($startedUnix - 2)) { Ng $name "90 秒待っても、入れ直しのあとの印にならない (alive_at は $((Get-UnixNow) - [int64]$alive) 秒前、sensor = '$sensor')"; return }
        if ($sensor -ne 'kernel') { Ng $name "入れ直しのあと、見守りの方式が '$sensor' になった (期待: kernel)"; return }
        Ok $name "sensor = kernel、alive_at は $((Get-UnixNow) - [int64]$alive) 秒前"
    }

    Check '入れ直しのあと: 置き換え中の一時ファイルが残っていない' {
        $name = '入れ直しのあと: 置き換え中の一時ファイルが残っていない'
        $new = Get-MarkedFiles $dir $script:NewMark
        if ($new.Count) { Ng $name ("*$($script:NewMark)* が残っている: " + ($new -join ', ')) }
        else { Ok $name "*$($script:NewMark)* は無い" }
    }

    Check '入れ直しのあと: 退けたファイルは、再起動で消える予約に入っている' {
        $name = '入れ直しのあと: 退けたファイルは、再起動で消える予約に入っている'
        $aside = Get-MarkedFiles $dir $script:AsideMark
        if ($aside.Count -eq 0) { Ok $name "*$($script:AsideMark)* は無い (使用中のファイルが無かったか、もう消えた)"; return }
        $pending = Get-PendingDeletes
        $notPending = @($aside | Where-Object { $pending -notcontains $_ })
        if ($notPending.Count) { Warn $name ("退けたファイル $($aside.Count) 個のうち、予約に無いもの: " + ($notPending -join ', ') + ' (取り外しのときに消える。E の「フォルダが無い」で確かめる)') }
        else { Ok $name ("退けたファイル $($aside.Count) 個、すべて予約にある: " + (($aside | ForEach-Object { Split-Path -Leaf $_ }) -join ', ')) }
    }

    Check '入れ直しのあと: ファイルの中身が配布物と同じ' {
        $name = '入れ直しのあと: ファイルの中身が配布物と同じ'
        $problems = Get-InstalledFileProblems $script:PackageDir $dir
        if ($problems.Count) { Ng $name ($problems -join ' / ') }
        else { Ok $name 'exe 2 本、rules、driver 3 ファイルの SHA-256 が配布物と同じ。data\ がある' }
    }

    Check '入れ直しのあと: 登録の情報と鍵が変わっていない' {
        $name = '入れ直しのあと: 登録の情報と鍵が変わっていない'
        $regAfter = Get-RegistrationFingerprint
        $problems = @()
        if (-not $regBefore.KeyHash) { $problems += '入れ直しの前に鍵を読めなかった (比べられない)' }
        if (-not $regAfter.KeyHash) { $problems += '入れ直しのあと、鍵が無い (secret\AgentKey)' }
        elseif ($regBefore.KeyHash -and $regAfter.KeyHash -ne $regBefore.KeyHash) { $problems += '鍵 (secret\AgentKey) が書き換わった' }
        if ($regAfter.Server -ne $regBefore.Server) { $problems += "サーバのアドレスが変わった: '$($regBefore.Server)' → '$($regAfter.Server)'" }
        if ($problems.Count) { Ng $name ($problems -join ' / ') }
        else { Ok $name "ServerUrl = $($regAfter.Server)、鍵は入れ直しの前と同じ" }
    }

    Check '入れ直しのあと: トレイとローカル画面' {
        $name = '入れ直しのあと: トレイとローカル画面'
        $trayExe = Join-Path $dir 'sheepdogw.exe'
        $trayAfter = 0
        for ($i = 0; $i -lt 10; $i++) {
            $trayAfter = Get-InstalledTrayCount
            if ($trayAfter -gt 0) { break }
            Start-Sleep -Seconds 1
        }
        $restarted = ($trayAfter -gt 0)
        $desktop = Test-InteractiveDesktop
        if (-not $restarted) {
            # setup restarts the tray it closed for the replacement, if there is a desktop.
            # If it is not running, start it the same way as in C and still check that the reinstalled exe shows the page.
            if (-not (Test-Path -LiteralPath $trayExe)) { Ng $name 'sheepdogw.exe が無い'; return }
            # Without a desktop, setup is right not to restart it, and it cannot be started from here either.
            if (-not $desktop) { Warn $name '確かめていない: デスクトップの無い実行 (PowerShell Direct、SYSTEM で流す配布ツールなど) では、トレイを始められない。トレイとローカル画面は、次のサインインで始まる'; return }
            Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') -ArgumentList ('"' + $trayExe + '"')
        }
        for ($i = 0; $i -lt 20 -and -not (Test-LocalPortOpen); $i++) { Start-Sleep -Seconds 1 }
        if (-not (Test-LocalPortOpen)) { Ng $name "127.0.0.1:$($script:LocalPort) が 20 秒たっても開かない (トレイは$(if ($restarted) { '動いている' } else { '起こし直した' }))"; return }
        $page = Invoke-LocalHttp '/' "127.0.0.1:$($script:LocalPort)"
        if (-not $page -or $page.Status -ne 200 -or $page.Body -notmatch '<title>sheepdog</title>') {
            Ng $name ("ローカル画面が応えない (HTTP " + $(if ($page) { $page.Status } else { 'なし' }) + ')'); return
        }
        $ver = ''
        $state = Get-LocalState
        if ($state) { $ver = [string]$state.v }
        if ($ver -ne $script:PackageVersion) { Ng $name "ローカル画面の版が $ver (配布物は $($script:PackageVersion))"; return }
        if ($restarted) { Ok $name "トレイは動いている ($trayAfter 個)、ローカル画面は HTTP 200、版 $ver" }
        else {
            Ng $name ("入れ直しのあと、トレイが動いていない (入れ直しの前は $trayBefore 個。デスクトップから流したので、setup が起こし直すはず)。" +
                      "手で起こすと、ローカル画面は HTTP 200、版 $ver")
        }
    }

    Check '入れ直しの記録に失敗の行が無い' {
        $name = '入れ直しの記録に失敗の行が無い'
        $tail = Read-LogTail $script:SetupLog $logStart 400    # do not wrap in @( ) (the function returns the array as a single value)
        $lines = @($r.Lines) + $tail
        $bad = Get-SetupLogProblems $lines
        if ($bad.Count) { Ng $name (($bad | ForEach-Object { $_ -replace '^\[[^\]]*\]\s*', '' }) -join ' / ') }
        else { Ok $name "COULD NOT RESTORE も failed も無い ($($script:SetupLog) の今回の分と、画面の行)" }
    }

    if ((Get-NgCount 'C2 入れ直し') -gt 0) { Copy-LogIntoReport '導入の記録 (入れ直しの分)' $script:SetupLog $logStart 200 }
}

# ============================================================ D Uninstall

function Invoke-Uninstall {
    Start-Phase 'D 取り外し'
    $exe = Join-Path $script:PackageDir 'sheepdog.exe'
    if ($UninstallFromInstalled) {
        $installed = Join-Path $script:InstallDir 'sheepdog.exe'
        if (Test-Path -LiteralPath $installed) { $exe = $installed }
        else { Warn '入れた先の exe で取り外す' '入れた先に sheepdog.exe が無いので、配布物の exe で取り外す' }
    }
    # Uninstall deletes the service log. Copy it to this log first so that the cause can be traced.
    Copy-LogIntoReport 'サービスの記録' (Join-Path $script:InstallDir 'data\sheepdog.log') 0 80

    # Always pass --quiet. Without it a confirmation window and an elevation prompt appear and the script stops here.
    Write-Log "  実行: `"$exe`" uninstall --quiet"
    Check '取り外し (uninstall --quiet) が成功する' {
        $r = Invoke-Agent $exe @('uninstall', '--quiet') 300
        if ($r.TimedOut) { Ng '取り外し (uninstall --quiet) が成功する' '5 分たっても終わらないので止めた' }
        elseif ($r.ExitCode -eq 0) { Ok '取り外し (uninstall --quiet) が成功する' '終了コード 0' }
        else { Ng '取り外し (uninstall --quiet) が成功する' "終了コード $($r.ExitCode): $(Get-UninstallExitText $r.ExitCode)" }
        if (@($r.Lines | Where-Object { $_ -match 'Restart this PC to finish' }).Count) {
            $script:RebootNeeded = $true
            Info '取り外しが「再起動が要る」と言った' 'ドライバが再起動までメモリに残る。再起動するまでは入れ直せない (setup は終了コード 15)'
        }
    }

    if ((Get-NgCount '') -gt 0) {
        # When something went wrong: the part of the elevated setup / uninstall log added by this run
        Copy-LogIntoReport '導入の記録' $script:SetupLog $script:SetupLogStart 200
    }
}

# ============================================================ E Leftovers

function Invoke-LeftoverChecks {
    Start-Phase 'E 何も残っていないこと'
    $dir = $script:InstallDir

    Check 'サービス sheepdog が無い' {
        $st = Get-ScState $script:AgentSvc
        for ($i = 0; $i -lt 10 -and $st.Exists; $i++) { Start-Sleep -Seconds 1; $st = Get-ScState $script:AgentSvc }
        $reg = Get-SvcReg $script:AgentSvc
        if (-not $st.Exists -and -not $reg) { Ok 'サービス sheepdog が無い' '' }
        elseif ($reg -and $reg.DeleteFlag) { Warn 'サービス sheepdog が無い' "削除待ち (STATE=$($st.State))。再起動で消える" }
        else { Ng 'サービス sheepdog が無い' "残っている (STATE=$($st.State))" }
    }

    Check 'sheepdog のプロセスが無い' {
        $procs = Get-InstalledProcesses
        for ($i = 0; $i -lt 10 -and $procs.Count; $i++) { Start-Sleep -Seconds 1; $procs = Get-InstalledProcesses }
        if ($procs.Count) { Ng 'sheepdog のプロセスが無い' (($procs | ForEach-Object { "$($_.Name) (PID $($_.ProcessId))" }) -join '、') }
        else { Ok 'sheepdog のプロセスが無い' '' }
    }

    Check 'ローカル画面が閉じている' {
        if (Test-LocalPortOpen) { Ng 'ローカル画面が閉じている' "127.0.0.1:$($script:LocalPort) がまだ開いている (トレイが残っている)" }
        else { Ok 'ローカル画面が閉じている' '' }
    }

    Check 'ドライバが外れている (fltmc)' {
        $lines = @(Invoke-Native "$env:windir\System32\fltmc.exe" @('filters'))
        if ($LASTEXITCODE -ne 0) { Ng 'ドライバが外れている (fltmc)' ("fltmc filters が失敗: " + ($lines -join ' ')); return }
        $alt = Find-FilterAltitude $lines
        if (-not $alt) { Ok 'ドライバが外れている (fltmc)' 'ファイルの見張りは外れている'; return }
        # Driver 1.0.0.0 does not stop completely when uninstalled and stays in memory until a restart
        # If uninstall says that a restart is needed, or the
        # service is waiting for deletion, it goes away after a restart.
        $reg = Get-SvcReg $script:SensorSvc
        if ($script:RebootNeeded -or ($reg -and $reg.DeleteFlag)) {
            Warn 'ドライバが外れている (fltmc)' ("fltmc filters にまだ $($script:SensorSvc) がある (高度 $alt)。削除待ちなので、再起動で消える。" +
                '再起動のあと、fltmc filters に無いことを確かめる')
        } else {
            Ng 'ドライバが外れている (fltmc)' "fltmc filters にまだ $($script:SensorSvc) がある (高度 $alt)。削除待ちの印も、取り外しからの「再起動が要る」も無い"
        }
    }

    Check 'ドライバのサービスが無い' {
        $st = Get-ScState $script:SensorSvc
        $reg = Get-SvcReg $script:SensorSvc
        if (-not $st.Exists -and -not $reg) { Ok 'ドライバのサービスが無い' '' }
        elseif ($reg -and $reg.DeleteFlag) {
            Warn 'ドライバのサービスが無い' ("削除待ち (STATE=$($st.State))。ドライバの本体は再起動までメモリに残り、再起動で消える。" +
                '再起動のあと sc.exe query sheepdogsensor が「存在しません」になることを確かめる')
        }
        else { Ng 'ドライバのサービスが無い' "残っている (STATE=$($st.State)、削除待ちの印なし)" }
    }

    Check 'ドライバストアに残っていない' {
        $store = Get-DriverStoreLeftovers
        if ($store.Count) { Ng 'ドライバストアに残っていない' ($store -join '、') }
        else { Ok 'ドライバストアに残っていない' '' }
    }

    Check 'フォルダが無い' {
        # Uninstall ends after renaming the running exe to "<name>.old-<number>"; a separate command
        # waits until that file can be deleted (about 10 minutes at most) and deletes the whole folder.
        # It is normally gone in a few seconds, so wait up to 30 seconds.
        $waited = 0
        while ((Test-Path -LiteralPath $dir) -and $waited -lt 30) { Start-Sleep -Seconds 2; $waited += 2 }
        if (-not (Test-Path -LiteralPath $dir)) { Ok 'フォルダが無い' "$dir (取り外しのあと $waited 秒以内に消えた)"; return }
        $left = @(Get-ChildItem -LiteralPath $dir -Recurse -Force | ForEach-Object { $_.FullName })
        $pending = Get-PendingDeletes
        $rel = { param($p) if ($p.Length -gt $dir.Length) { $p.Substring($dir.Length + 1) } else { '(フォルダ自身)' } }
        $names = (@($left | ForEach-Object { & $rel $_ }) -join '、')
        if (-not $names) { $names = '中身は空' }
        # Files renamed out of the way are deleted by the cleanup command or by a restart (some can be
        # inside data\ and so on). The folder goes with them if it holds nothing else, so look at files only.
        $files = @($left | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        $aside = @($files | Where-Object { (Split-Path -Leaf $_).Contains($script:AsideMark) })
        $other = @($files | Where-Object { -not (Split-Path -Leaf $_).Contains($script:AsideMark) -and $pending -notcontains $_ })
        if ($other.Count -eq 0) {
            Warn 'フォルダが無い' ("まだ残っている: $dir ($names)。残りは、使用中で退けたファイル ($($aside.Count) 個) か「再起動のときに消す」" +
                '予約に入っているものだけ。10 分ほどで後片付けが消すか、再起動で消える。あとで、フォルダが無いことを確かめる')
        } else {
            Ng 'フォルダが無い' ("残っている: $dir ($names)。このうち、後片付けでも再起動でも消えないもの: " +
                (@($other | ForEach-Object { & $rel $_ }) -join '、'))
        }
    }

    Check 'Run キーに無い' {
        $v = (Get-ItemProperty -LiteralPath $script:RunKey).PSObject.Properties[$script:RunValue]
        if ($v) { Ng 'Run キーに無い' "残っている: $($v.Value)" } else { Ok 'Run キーに無い' '' }
    }

    Check 'アンインストール項目が無い' {
        if (Test-Path -LiteralPath $script:UninstKey) { Ng 'アンインストール項目が無い' '残っている' } else { Ok 'アンインストール項目が無い' '' }
    }

    Check '登録の情報が無い' {
        if (Test-Path -LiteralPath $script:StateKey) { Ng '登録の情報が無い' 'HKLM\SOFTWARE\sheepdog が残っている (鍵の secret も含めて消えるはず)' } else { Ok '登録の情報が無い' '' }
    }

    Check '導入の記録 (残るのが正しい)' {
        if (Test-Path -LiteralPath $script:SetupLog) { Info '導入の記録 (残るのが正しい)' "$($script:SetupLog) は取り外しても残る (原因を追うための記録)" }
        else { Info '導入の記録 (残るのが正しい)' "$($script:SetupLog) が無い" }
    }

    if ($script:RebootNeeded) {
        Warn '再起動が要る' ('取り外しは終わったが、ドライバが再起動までメモリに残っている。PC を再起動して、' +
            'sc.exe query sheepdogsensor が「存在しません」(1060) になることと、フォルダが消えていることを確かめる')
    }
}

# ============================================================ Dry run

function Show-DryRunPlan {
    Start-Phase 'B-E 空実行 (何も変えない)'
    $pkg = $script:PackageDir
    if (-not $pkg) { $pkg = '<配布物>' }
    $tok = '<登録コード>'
    $allow = ''
    if ($AllowHttp) { $allow = ' --allow-http' }
    Skip 'B 導入' "実行するはずのコマンド: `"$pkg\sheepdog.exe`" setup --quiet --server $Server$allow --token $tok"
    Skip 'C 導入後の確認' ("確かめるはずのもの: $($script:InstallDir) のファイルと ACL、サービス $($script:AgentSvc)、" +
        "fltmc filters の $($script:SensorSvc) (高度 $($script:Altitude))、status.json の sensor = kernel と server_ok、" +
        "登録の情報と鍵の置き場所 (secret)、アンインストール項目、Run キー、http://127.0.0.1:$($script:LocalPort)/")
    if ($SkipReinstall) { Skip 'C2 入れ直し' '-SkipReinstall なので省く' }
    else {
        Skip 'C2 入れ直し' ("実行するはずのコマンド: `"$pkg\sheepdog.exe`" setup --quiet。確かめるはずのもの: 終了コード 0、" +
            "サービスの PID が変わる、ドライバストアの一式が 1 つだけ、status.json が新しい、*$($script:NewMark)* が残らない、ファイルの中身、" +
            '登録の情報と鍵が変わらない、トレイとローカル画面、導入の記録に失敗の行が無い')
    }
    $from = "$pkg\sheepdog.exe"
    if ($UninstallFromInstalled) { $from = "$($script:InstallDir)\sheepdog.exe" }
    Skip 'D 取り外し' "実行するはずのコマンド: `"$from`" uninstall --quiet"
    Skip 'E 何も残っていないこと' 'サービス、プロセス、fltmc、ドライバのサービス、ドライバストア、フォルダ、Run キー、アンインストール項目、登録の情報'
}

# ============================================================ Summary

function Show-Summary {
    Write-Log ''
    Write-Log '===== まとめ =====' 'Cyan'
    $count = @{}
    foreach ($s in 'OK', 'NG', 'WARN', 'SKIP', 'INFO') { $count[$s] = @($script:Results | Where-Object { $_.Status -eq $s }).Count }
    Write-Log ("OK {0} / NG {1} / WARN {2} / SKIP {3} / INFO {4}" -f $count.OK, $count.NG, $count.WARN, $count.SKIP, $count.INFO)
    foreach ($r in @($script:Results | Where-Object { $_.Status -eq 'NG' })) { Write-Log "  NG   [$($r.Phase)] $($r.Name) -- $($r.Detail)" 'Red' }
    foreach ($r in @($script:Results | Where-Object { $_.Status -eq 'WARN' })) { Write-Log "  WARN [$($r.Phase)] $($r.Name) -- $($r.Detail)" 'Yellow' }
    if ($script:DryRun) {
        Write-Log '空実行でした。PC は何も変えていません。' 'Yellow'
    } elseif ($count.NG -eq 0) {
        Write-Log '通し検証は通りました。' 'Green'
        if ($TestSignedDriver) {
            Write-Log 'ただし、ドライバはテスト用の署名です。Microsoft の署名が付いた配布物での通しは、別に要ります。' 'Yellow'
        }
    } else {
        Write-Log '通し検証は通っていません (NG があります)。' 'Red'
    }
    if ($script:InstallAttempted -and $count.WARN -gt 0) {
        Write-Log '「再起動で消える」と出たものは、PC を再起動してから消えたことを確かめてください。'
    }
    Write-Log "ログ: $($script:LogPath)"
}

# ============================================================ Main

function Invoke-Main {
    $script:Elevated = $false
    $script:PackageOk = $false
    $script:PackageVersion = ''
    $script:ServerOk = $false
    $script:ProductionSigning = $false
    $script:HadRegistration = $false
    $script:InstallAttempted = $false
    $script:TokenValue = ''
    $script:RebootNeeded = $false
    $script:SetupLogStart = Get-FileLength $script:SetupLog

    # Package folder
    $script:PackageDir = $PackageDir
    if (-not $script:PackageDir) {
        $dist = Join-Path $script:Root 'dist'
        $candidates = @(Get-ChildItem -Path $dist -Directory -Filter 'sheepdog-*' -ErrorAction SilentlyContinue |
                        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'sheepdog.exe') } |
                        Sort-Object @{ Expression = { $_.Name -like '*-unsigned' } }, @{ Expression = { $_.LastWriteTime }; Descending = $true })
        if ($candidates.Count) { $script:PackageDir = $candidates[0].FullName }
        else { $script:PackageDir = Join-Path $dist 'sheepdog-<版>' }
    } elseif (Test-Path -LiteralPath $script:PackageDir) {
        $script:PackageDir = (Resolve-Path -LiteralPath $script:PackageDir).Path
    }

    # Log
    $script:LogPath = $LogFile
    if (-not $script:LogPath) {
        $script:LogPath = Join-Path (Join-Path $script:Root 'dist') ("verify-install-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    }
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $script:LogPath))

    # Registration code (not asked for in a dry run)
    $script:TokenValue = "$Token".Trim()
    if (-not $script:TokenValue -and -not $script:DryRun -and [Environment]::UserInteractive -and (Test-Elevated)) {
        $script:TokenValue = "$(Read-Host '登録コード (管理画面の「パソコン」のページで発行したもの。無ければそのまま Enter)')".Trim()
    }
    if ($script:TokenValue) { $script:Secret = $script:TokenValue }

    Write-Log "sheepdog 通し検証  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Write-Log "  PC         : $env:COMPUTERNAME ($([Environment]::OSVersion.VersionString))"
    Write-Log "  PowerShell : $($PSVersionTable.PSVersion)"
    Write-Log "  配布物     : $($script:PackageDir)"
    Write-Log "  サーバ     : $Server"
    Write-Log "  入れる先   : $($script:InstallDir)"
    if ($TestSignedDriver) { Write-Log '  ドライバ   : テスト用の署名 (-TestSignedDriver。仮想マシンでの確認用)' 'Yellow' }
    if ($script:DryRun) { Write-Log '  空実行 (-WhatIf): PC を変える操作はしない' 'Yellow' }

    Invoke-Preflight

    if ($script:DryRun) {
        Show-DryRunPlan
    } elseif ((Get-NgCount 'A 前提') -gt 0) {
        Write-Log ''
        Write-Log '前提がそろっていないので、導入はしません (PC は何も変えていません)。' 'Red'
    } else {
        $script:InstallAttempted = $true
        try {
            try { Invoke-Install } catch { Ng '導入' "止まった: $($_.Exception.Message)" }
            try { Invoke-PostInstallChecks } catch { Ng '導入後の確認' "止まった: $($_.Exception.Message)" }
            if ($SkipReinstall) { Start-Phase 'C2 入れ直し'; Skip '入れ直し' '-SkipReinstall なので省いた' }
            else { try { Invoke-Reinstall } catch { Ng '入れ直し' "止まった: $($_.Exception.Message)" } }
        } finally {
            # This part always runs (after a failure on the way, and after Ctrl+C)
            try { Invoke-Uninstall } catch { Ng '取り外し' "止まった: $($_.Exception.Message)" }
            try { Invoke-LeftoverChecks } catch { Ng '残りの確認' "止まった: $($_.Exception.Message)" }
        }
    }

    Show-Summary
    $script:ExitCode = 0
    if ((Get-NgCount '') -gt 0) { $script:ExitCode = 1 }
}

# When dot-sourced (. .\verify-install.ps1), only load the helpers and do nothing
if ($MyInvocation.InvocationName -ne '.') {
    $script:ExitCode = 1
    Invoke-Main | Out-Null
    exit $script:ExitCode
}
