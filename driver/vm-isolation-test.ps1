#requires -RunAsAdministrator
<#
  Checks sheepdog-sensor.sys on a real machine. Detects the driver version and checks what fits it.
    1.1.0.0 (ABI 3): watching, terminating processes, access rights, unload, how old commands are
                     refused. This version does not isolate.
    1.0.2.0 (ABI 2): the above, plus isolation by the driver (K1 / K2). A trial version.

  *** Run this only inside a virtual machine made for testing. This script really does cut the
      network of the PC it runs on. It refuses to run on a PC that is not a virtual machine.
      (To test on a physical machine, such as an ARM64 one: -ThisIsATestMachine <name of that PC>)

  What you need (put these in the same folder as this script):
    sheepdog-sensor.sys   the driver to check
    sheepdog-sensor.inf / .cat   when checking the package signed by Microsoft
    sheepdog.exe          (optional; used only by Release and OffWithoutDriver on 1.0.2.0) when
                          checking that the agent's "isolate off" clears the driver's isolation
                          and its record

  This script looks at the driver only. Isolation by the agent (the current design) is checked
  with scripts\vm-isolate-test.ps1.

  Order for 1.1.0.0 (one line at a time; look at the result before the next one):
    .\vm-isolation-test.ps1 -Phase Install                    install and start the driver
    .\vm-isolation-test.ps1 -Phase Info                       version, memory integrity
    .\vm-isolation-test.ps1 -Phase Acl                        cannot be opened with standard rights
    .\vm-isolation-test.ps1 -Phase Events                     the 7 kinds of events arrive
    .\vm-isolation-test.ps1 -Phase Config                     configuration commands (kinds on/off, access rights, watched locations)
    .\vm-isolation-test.ps1 -Phase Image                      module loads (off by default; arrive on request; can be limited to drivers)
    .\vm-isolation-test.ps1 -Phase Kill                       terminating a process, and targets that must be refused (protected processes and so on)
    .\vm-isolation-test.ps1 -Phase Kill -TryCritical          (after making a checkpoint) csrss is refused
    .\vm-isolation-test.ps1 -Phase Legacy                     the old isolation commands are refused
    .\vm-isolation-test.ps1 -Phase StaleRecord                does not isolate even if an earlier version's record is left
    .\vm-isolation-test.ps1 -Phase Unload                     stop, then start again
    .\vm-isolation-test.ps1 -Phase Uninstall                  clean up (fltmc unload -> delete)
  With driver 1.1.0.0, the isolation phases (Isolate / AfterReboot / Release / Recover /
  OffWithoutDriver) do nothing and end with exit code 3.

  Order for 1.0.2.0 . 1.0.2.0 is a trial version that will not be
  submitted; this order is kept as a record.
  This script itself does the isolating (it sends the command straight to the driver). "isolate on"
  in the current sheepdog.exe does not use the driver, so it cannot be used to check isolation by
  the driver. "isolate off" releases the driver's isolation in both old and current builds.
    .\vm-isolation-test.ps1 -Phase Install                    install and start the driver
    .\vm-isolation-test.ps1 -Phase Info                       version, state, memory integrity
    .\vm-isolation-test.ps1 -Phase Acl                        cannot be opened with standard rights
    .\vm-isolation-test.ps1 -Phase Isolate -Server <host:port> isolate and check the traffic
    Restart-Computer                                          restart
    .\vm-isolation-test.ps1 -Phase AfterReboot -Server <host:port>   the isolation is kept
    .\vm-isolation-test.ps1 -Phase Unload                     stop, then start again
    .\vm-isolation-test.ps1 -Phase Release                    release
    .\vm-isolation-test.ps1 -Phase Legacy                     the way an old agent calls the driver
    .\vm-isolation-test.ps1 -Phase Isolate -Server <host:port> isolate again, then
    .\vm-isolation-test.ps1 -Phase Recover                    the manual release steps
    .\vm-isolation-test.ps1 -Phase Isolate -Server <host:port> (if you have sheepdog.exe) isolate again, then
    .\vm-isolation-test.ps1 -Phase OffWithoutDriver           isolate off while the driver is not there
    .\vm-isolation-test.ps1 -Phase Uninstall                  clean up (fltmc unload -> delete)
  To also see what happens when uninstalling while still isolated, replace the last line with these two:
    .\vm-isolation-test.ps1 -Phase Isolate -Server <host:port>
    .\vm-isolation-test.ps1 -Phase Uninstall -KeepIsolated

  -Server  must stay reachable during isolation (the management server). Example: console.example.org:443
  -Control must not be reachable during isolation. The default is www.microsoft.com:443
  Results are appended to vm-isolation-test.log in the same folder.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Install', 'Info', 'Acl', 'Events', 'Config', 'Image', 'Kill', 'Legacy', 'StaleRecord', 'Isolate', 'AfterReboot', 'Unload', 'Release', 'Recover', 'OffWithoutDriver', 'Uninstall')]
    [string]$Phase,
    [switch]$TryCritical,
    [string]$Server,
    [string]$Control = 'www.microsoft.com:443',
    [switch]$KeepIsolated,
    [string]$ThisIsATestMachine
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$svc = 'sheepdogsensor'
$agentSvc = 'sheepdog'
$paramKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc\Parameters"
$log = Join-Path $here 'vm-isolation-test.log'
$script:ng = 0

function Say($m, $color = 'Gray') { Write-Host $m -ForegroundColor $color; Add-Content -Path $log -Value $m -Encoding UTF8 }
function Check([string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { Say "[OK] $what $detail" 'Green' } else { $script:ng++; Say "[NG] $what $detail" 'Red' }
}
function Note($m) { Say "     $m" 'DarkGray' }

# ---- Refuse unless this is a virtual machine ----------------------------
$cs = Get-CimInstance Win32_ComputerSystem
$isVm = ($cs.Model -match 'Virtual|VMware|KVM|QEMU|VirtualBox|HVM') -or
        ($cs.Manufacturer -match 'QEMU|VMware|innotek|Xen|Parallels')
if (-not $isVm -and $ThisIsATestMachine -ne $env:COMPUTERNAME) {
    Write-Host "この PC ($($cs.Manufacturer) $($cs.Model)) は仮想マシンではないようです。実行しません。" -ForegroundColor Red
    Write-Host 'このスクリプトは PC のネットワークを切り離します。仕事で使っている PC では動かさないでください。' -ForegroundColor Red
    Write-Host "テスト専用の実機で動かすときだけ: -ThisIsATestMachine $env:COMPUTERNAME" -ForegroundColor Yellow
    exit 2
}
Say "===== $(Get-Date -Format s)  Phase=$Phase  PC=$env:COMPUTERNAME ($($cs.Model)) =====" 'Cyan'

# ---- Talking to the driver (the same interface as src\sheepdog_sensor.h) ---
Add-Type @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
// one SD_KEVENT (2080 bytes): kind@0 pid@4 ppid@8 extra@12 access@16 time@24 image@32 cmdline@1056
public class SdEv {
    public uint Kind, Pid, Ppid, Extra, Access;
    public string Image, Cmdline;
}
public static class SdDrv {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inb, int inlen, byte[] outb, int outlen, out int ret, IntPtr ov);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr h, int cls, out byte info, int len, IntPtr retLen);

    public const uint GET_EVENTS  = 0x00226000;   // CTL_CODE(0x22, 0x800, BUFFERED, READ)
    public const uint GET_DROPPED = 0x00226004;   // CTL_CODE(0x22, 0x801, BUFFERED, READ)
    public const uint KILL        = 0x0022A008;   // CTL_CODE(0x22, 0x802, BUFFERED, WRITE)
    public const uint GET_INFO    = 0x00222010;   // CTL_CODE(0x22, 0x804, BUFFERED, ANY)
    public const uint ISOLATE     = 0x0022A00C;   // CTL_CODE(0x22, 0x803, BUFFERED, WRITE)
    public const uint ISOLATE_EX  = 0x0022A014;   // CTL_CODE(0x22, 0x805, BUFFERED, WRITE)
    public const uint SET_CONFIG   = 0x0022A018;  // CTL_CODE(0x22, 0x806, BUFFERED, WRITE)
    public const uint GET_CONFIG   = 0x0022201C;  // CTL_CODE(0x22, 0x807, BUFFERED, ANY)
    public const uint SET_REG_KEYS = 0x0022A020;  // CTL_CODE(0x22, 0x808, BUFFERED, WRITE)
    public const uint GET_REG_KEYS = 0x00222024;  // CTL_CODE(0x22, 0x809, BUFFERED, ANY)
    public const uint UNKNOWN     = 0x002223FC;   // CTL_CODE(0x22, 0x8FF, BUFFERED, ANY): no such command
    public const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    public const int EVENT_SIZE = 2080;

    // 0 = success, otherwise the Win32 error. "ret" = bytes written to outb.
    public static int IoctlAs(uint access, uint code, byte[] inb, byte[] outb, out int ret) {
        ret = 0;
        using (SafeFileHandle h = CreateFileW(@"\\.\sheepdogsensor", access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid) return Marshal.GetLastWin32Error() | 0x10000000;   // open failed
            bool ok = DeviceIoControl(h, code, inb, inb == null ? 0 : inb.Length, outb, outb == null ? 0 : outb.Length, out ret, IntPtr.Zero);
            return ok ? 0 : Marshal.GetLastWin32Error();
        }
    }
    public static int Ioctl(uint code, byte[] inb, byte[] outb, out int ret) {
        return IoctlAs(GENERIC_WRITE, code, inb, outb, out ret);
    }

    static string Str(byte[] b, int off) {
        string t = Encoding.Unicode.GetString(b, off, 1024);
        int z = t.IndexOf('\0');
        return z < 0 ? t : t.Substring(0, z);
    }
    public static SdEv Parse(byte[] b, int o) {
        SdEv e = new SdEv();
        e.Kind = BitConverter.ToUInt32(b, o); e.Pid = BitConverter.ToUInt32(b, o + 4);
        e.Ppid = BitConverter.ToUInt32(b, o + 8); e.Extra = BitConverter.ToUInt32(b, o + 12);
        e.Access = BitConverter.ToUInt32(b, o + 16);
        e.Image = Str(b, o + 32); e.Cmdline = Str(b, o + 1056);
        return e;
    }
    // take everything the driver holds right now (at most "rounds" batches of 64).
    // err: 0 = fine, otherwise the Win32 error of the open or of the command.
    public static List<SdEv> Drain(int rounds, out int err) {
        List<SdEv> all = new List<SdEv>();
        byte[] buf = new byte[EVENT_SIZE * 64];
        err = 0;
        using (SafeFileHandle h = CreateFileW(@"\\.\sheepdogsensor", GENERIC_READ, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid) { err = Marshal.GetLastWin32Error() | 0x10000000; return all; }
            for (int r = 0; r < rounds; r++) {
                int ret;
                if (!DeviceIoControl(h, GET_EVENTS, null, 0, buf, buf.Length, out ret, IntPtr.Zero)) { err = Marshal.GetLastWin32Error(); break; }
                if (ret == 0) break;
                for (int o = 0; o + EVENT_SIZE <= ret; o += EVENT_SIZE) all.Add(Parse(buf, o));
            }
        }
        return all;
    }
    // open another process the way a memory reader would (raises a process-access event). 0 = opened.
    public static int OpenForRead(uint pid) {
        IntPtr h = OpenProcess(0x0010, false, pid);   // PROCESS_VM_READ
        if (h == IntPtr.Zero) return Marshal.GetLastWin32Error();
        CloseHandle(h);
        return 0;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFO {
        public int cb; public IntPtr lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId; }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr retSize);
    [DllImport("kernel32.dll")]
    static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);

    // start "cmdline" so that Windows records "parentPid" as its parent although THIS process makes the
    // call (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS). Returns the new pid, or 0 with err = the Win32 error.
    public static uint SpawnWithParent(uint parentPid, string cmdline, out int err) {
        err = 0;
        IntPtr hParent = OpenProcess(0x0080, false, parentPid);   // PROCESS_CREATE_PROCESS
        if (hParent == IntPtr.Zero) { err = Marshal.GetLastWin32Error(); return 0; }
        IntPtr size = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        IntPtr list = Marshal.AllocHGlobal(size);
        IntPtr val = Marshal.AllocHGlobal(IntPtr.Size);
        uint pid = 0;
        try {
            if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) { err = Marshal.GetLastWin32Error(); return 0; }
            Marshal.WriteIntPtr(val, hParent);
            if (UpdateProcThreadAttribute(list, 0, (IntPtr)0x00020000, val, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
                STARTUPINFOEX si = new STARTUPINFOEX();
                si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
                si.lpAttributeList = list;
                PROCESS_INFORMATION pi;
                // EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW
                if (CreateProcessW(null, new StringBuilder(cmdline), IntPtr.Zero, IntPtr.Zero, false, 0x00080000 | 0x08000000, IntPtr.Zero, null, ref si, out pi)) {
                    pid = pi.dwProcessId; CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                } else err = Marshal.GetLastWin32Error();
            } else err = Marshal.GetLastWin32Error();
            DeleteProcThreadAttributeList(list);
        } finally { Marshal.FreeHGlobal(list); Marshal.FreeHGlobal(val); CloseHandle(hParent); }
        return pid;
    }
    // how Windows protects a process: the PS_PROTECTION byte (0 = not protected), or -1 = cannot tell.
    // Only asks Windows; sends nothing to the driver.
    public static int Protection(uint pid) {
        IntPtr h = OpenProcess(0x1000, false, pid);   // PROCESS_QUERY_LIMITED_INFORMATION
        if (h == IntPtr.Zero) return -1;
        byte b;
        int st = NtQueryInformationProcess(h, 61, out b, 1, IntPtr.Zero);   // ProcessProtectionInformation
        CloseHandle(h);
        return st == 0 ? (int)b : -1;
    }
}
"@

function Get-DriverInfo {
    $out = New-Object byte[] 48
    $ret = 0
    $e = [SdDrv]::Ioctl([SdDrv]::GET_INFO, $null, $out, [ref]$ret)
    if ($e -ne 0) { return [pscustomobject]@{ Error = $e } }
    $u = 0..11 | ForEach-Object { [BitConverter]::ToUInt32($out, 4 * $_) }
    $v = $u[2]
    [pscustomobject]@{
        Error = 0; Size = $u[0]; Abi = $u[1]
        Version = '{0}.{1}.{2}.{3}' -f (($v -shr 24) -band 255), (($v -shr 16) -band 255), (($v -shr 8) -band 255), ($v -band 255)
        Features = $u[3]; CanIsolate = [bool]($u[3] -band 1)
        State = @('OFF', 'ON', 'PENDING')[[Math]::Min([int]$u[4], 2)]
        Flags = $u[5]; Count = $u[6]
        Persisted = [bool]($u[7] -band 1); Restored = [bool]($u[7] -band 2); Fallback = [bool]($u[7] -band 4)
        ApplyStatus = '0x{0:X8}' -f $u[8]; PersistStatus = '0x{0:X8}' -f $u[9]
        ConfigGeneration = $u[10]; CanConfig = (($u[3] -band 0x30) -eq 0x30)
        KillGuard = [bool]($u[3] -band 0x40)
        CreatorPid = [bool]($u[3] -band 0x80); ImageLoad = [bool]($u[3] -band 0x100)
    }
}

# ---- Configuration commands (SD_CONFIG is 32 bytes, SD_REG_KEYS is 16 + 256 x count) ----
function Get-DriverConfig {
    $out = New-Object byte[] 32; $ret = 0
    $e = [SdDrv]::Ioctl([SdDrv]::GET_CONFIG, $null, $out, [ref]$ret)
    if ($e -ne 0 -or $ret -ne 32) { return [pscustomobject]@{ Error = $(if ($e) { $e } else { -1 }) } }
    $u = 0..7 | ForEach-Object { [BitConverter]::ToUInt32($out, 4 * $_) }
    [pscustomobject]@{ Error = 0; Size = $u[0]; EventMask = $u[1]; AccessMask = $u[2]; Ring = $u[3]; Flags = $u[4]; Generation = $u[5] }
}
function New-ConfigBytes([uint32]$eventMask, [uint32]$accessMask, [uint32]$ring, [uint32]$flags = 0) {
    $b = New-Object byte[] 32
    [BitConverter]::GetBytes([uint32]32).CopyTo($b, 0)
    [BitConverter]::GetBytes($eventMask).CopyTo($b, 4)
    [BitConverter]::GetBytes($accessMask).CopyTo($b, 8)
    [BitConverter]::GetBytes($ring).CopyTo($b, 12)
    [BitConverter]::GetBytes($flags).CopyTo($b, 16)
    , $b
}
function Set-DriverConfig([uint32]$eventMask, [uint32]$accessMask, [uint32]$ring, [uint32]$flags = 0) {
    $ret = 0
    [SdDrv]::Ioctl([SdDrv]::SET_CONFIG, (New-ConfigBytes $eventMask $accessMask $ring $flags), $null, [ref]$ret)
}
# Builds the list of watched locations. Passing $count changes only the count field (to check that it is refused)
function New-RegKeysBytes([string[]]$keys, [int]$count = -1) {
    $b = New-Object byte[] 16400
    [BitConverter]::GetBytes([uint32]16400).CopyTo($b, 0)
    [BitConverter]::GetBytes([uint32]$(if ($count -ge 0) { $count } else { $keys.Count })).CopyTo($b, 4)
    for ($k = 0; $k -lt $keys.Count -and $k -lt 64; $k++) {
        $w = [Text.Encoding]::Unicode.GetBytes($keys[$k])
        [Array]::Copy($w, 0, $b, 16 + 256 * $k, [Math]::Min($w.Length, 256))
    }
    , $b
}
function Get-DriverRegKeys {
    $out = New-Object byte[] 16400; $ret = 0
    $e = [SdDrv]::Ioctl([SdDrv]::GET_REG_KEYS, $null, $out, [ref]$ret)
    if ($e -ne 0 -or $ret -ne 16400) { return [pscustomobject]@{ Error = $(if ($e) { $e } else { -1 }) } }
    $n = [int][BitConverter]::ToUInt32($out, 4)
    $list = for ($k = 0; $k -lt $n; $k++) { ([Text.Encoding]::Unicode.GetString($out, 16 + 256 * $k, 256) -split "`0")[0] }
    [pscustomobject]@{ Error = 0; Count = $n; Keys = @($list); Raw = $out }
}

function Show-DriverInfo {
    $i = Get-DriverInfo
    if ($i.Error -ne 0) {
        if ($i.Error -band 0x10000000) { Say "ドライバのデバイスを開けない (エラー $($i.Error -band 0xFFFFFFF))。読み込まれていない?" 'Yellow' }
        elseif ($i.Error -eq 1) { Say 'GET_INFO に答えない = 古いドライバ (1.0.0.0 / 1.0.1.0)' 'Yellow' }
        else { Say "GET_INFO が失敗 (エラー $($i.Error))" 'Yellow' }
    } elseif (-not $i.CanIsolate) {
        Say ("ドライバ {0} / ABI {1} / features 0x{2:X} / 切り離しをしない版 (状態の欄は {3})" -f $i.Version, $i.Abi, $i.Features, $i.State)
    } else {
        Say ("ドライバ {0} / ABI {1} / 切り離し {2} / 例外の印 0x{3:X} / 通す相手 {4} 件 / 記録 {5} / 起動時に戻した {6} / apply {7} / persist {8}" -f `
            $i.Version, $i.Abi, $i.State, $i.Flags, $i.Count, $i.Persisted, $i.Restored, $i.ApplyStatus, $i.PersistStatus)
    }
    $i
}

# The isolation phases run only on a version whose driver says it can isolate (1.0.2.0)
function Require-IsolatingDriver {
    $i = Get-DriverInfo
    if ($i.Error -eq 0 -and -not $i.CanIsolate) {
        Say "この版のドライバ ($($i.Version) / ABI $($i.Abi)) は切り離さない。Phase $Phase は何も確かめずに終わる。" 'Yellow'
        Say '切り離しはエージェントの側の確認 (scripts\vm-isolate-test.ps1) で見る。この版で通す順番は、このファイルの先頭にある。' 'Yellow'
        exit 3
    }
}

# With $ErrorActionPreference = 'Stop', Windows PowerShell 5.1 throws as soon as an external command
# writes one line to standard error (sheepdog.exe writes there even on success). Use 'Continue' just here
function Invoke-Native([scriptblock]$block) {
    $ErrorActionPreference = 'Continue'
    & $block 2>&1 | ForEach-Object { "$_" }
}
# On a slow virtual machine, stopping and starting can take longer than a fixed wait. Wait until the state is reached (at most $sec seconds)
function Wait-SvcState([string]$name, [string]$want, [int]$sec = 15) {
    for ($n = 0; $n -lt $sec * 4; $n++) { if ((Get-SvcState $name) -eq $want) { return }; Start-Sleep -Milliseconds 250 }
}

# Whether an executable has the "WDM driver" mark (0x2000 in DllCharacteristics). Only reads the file.
# $null if it cannot be read
function Test-WdmMark([string]$path) {
    try {
        $b = [IO.File]::ReadAllBytes($path)
        $pe = [BitConverter]::ToInt32($b, 0x3C)
        if ($pe -le 0 -or $pe + 24 + 72 -gt $b.Length -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { return $null }
        # DllCharacteristics is 70 bytes from the start of the optional header, in both 32-bit and 64-bit files
        [bool]([BitConverter]::ToUInt16($b, $pe + 24 + 70) -band 0x2000)
    } catch { $null }
}

# A running agent service would take the events first, so stop it. Returns $true if it was running
$script:agentStopped = $false       # this script stopped the agent (it is started again at the end)
$script:staleRecordPlaced = $false  # StaleRecord placed an earlier version's record (it is deleted at the end)
function Stop-AgentForTest([string]$why = 'イベントを先に取られないように') {
    if ((Get-SvcState $agentSvc) -ne 'RUNNING') { return $false }
    Note "エージェントのサービスを止める ($why。終わったら起こし直す)"
    $script:agentStopped = $true
    sc.exe stop $agentSvc | Out-Null
    Start-Sleep 3
    Wait-SvcState $agentSvc 'STOPPED' 30
    $true
}

# Starts the stopped agent again. Called both at the end of a phase and from the cleanup after a failure (the finally of the switch)
function Restore-Agent {
    if (-not $script:agentStopped) { return }
    $script:agentStopped = $false
    sc.exe start $agentSvc | Out-Null
}
# Deletes the record StaleRecord placed. If it stayed, loading the 1.0.2.0 trial version later would isolate the PC
function Remove-StaleRecord {
    if (-not $script:staleRecordPlaced) { return }
    Remove-ItemProperty -Path $paramKey -Name 'IsolateState' -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $paramKey -Name 'IsolateConfig' -ErrorAction SilentlyContinue
    $script:staleRecordPlaced = $false
}

function Resolve-Endpoints([string]$hostPort) {
    if ($hostPort -notmatch '^(?<h>.+):(?<p>\d+)$') { throw "host:port の形で指定する: $hostPort" }
    $h = $Matches.h.Trim('[', ']'); $p = [int]$Matches.p
    $addrs = [Net.Dns]::GetHostAddresses($h)
    foreach ($a in $addrs) { [pscustomobject]@{ Host = $h; Port = $p; Address = $a } }
}

# Builds an SD_ISOLATE_REQUEST (400 bytes)
function New-IsolateRequest([int]$state, [uint32]$flags, $endpoints) {
    $b = New-Object byte[] 400
    [BitConverter]::GetBytes([uint32]400).CopyTo($b, 0)
    [BitConverter]::GetBytes([uint32]$state).CopyTo($b, 4)
    [BitConverter]::GetBytes([uint32]$flags).CopyTo($b, 8)
    $n = 0
    foreach ($e in @($endpoints)) {
        if ($n -ge 16) { break }
        $o = 16 + 24 * $n
        $raw = $e.Address.GetAddressBytes()
        $b[$o] = if ($raw.Length -eq 4) { 4 } else { 6 }
        $b[$o + 1] = 6                                   # TCP
        [BitConverter]::GetBytes([uint16]$e.Port).CopyTo($b, $o + 2)
        $raw.CopyTo($b, $o + 4)
        $n++
    }
    [BitConverter]::GetBytes([uint32]$n).CopyTo($b, 12)
    $b
}

function Test-Tcp([string]$h, [int]$p, [int]$ms = 5000) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($h, $p)
        return ($t.Wait($ms) -and $c.Connected)
    } catch { return $false } finally { $c.Close() }
}

function Test-Loopback {
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $l.Start()
    try { return (Test-Tcp '127.0.0.1' ([int]$l.LocalEndpoint.Port) 3000) } finally { $l.Stop() }
}

function Test-Dns {
    try { [Net.Dns]::GetHostAddresses('www.msftconnecttest.com') | Out-Null; $true } catch { $false }
}

function Get-FilterCount {
    $f = Join-Path $env:TEMP 'sd-wfp-filters.xml'
    netsh wfp show filters file="$f" 2>&1 | Out-Null
    if (-not (Test-Path $f)) { return -1 }
    $n = ([regex]::Matches((Get-Content $f -Raw), 'sheepdog isolate</name>')).Count
    Remove-Item $f -Force -ErrorAction SilentlyContinue
    $n
}

function Get-Record {
    $p = Get-ItemProperty -Path $paramKey -ErrorAction SilentlyContinue
    if (-not $p) { return [pscustomobject]@{ State = $null; HasConfig = $false } }
    [pscustomobject]@{ State = $p.IsolateState; HasConfig = [bool]$p.IsolateConfig }
}

function Get-SvcState([string]$name) {
    $q = (sc.exe query $name) -join "`n"
    if ($q -match 'STATE\s+:\s+\d+\s+(\w+)') { $Matches[1] } else { 'ABSENT' }
}

function Split-HostPort([string]$hp) {
    if ($hp -notmatch '^(?<h>.+):(?<p>\d+)$') { throw "host:port の形で指定する: $hp" }
    @{ Host = $Matches.h.Trim('[', ']'); Port = [int]$Matches.p }
}

# What must hold during isolation
function Assert-Isolated([string]$serverHp) {
    $ctl = Split-HostPort $Control
    Check 'ループバック (127.0.0.1) に届く' (Test-Loopback)
    Check '名前解決 (DNS) ができる' (Test-Dns)
    Check "外 ($Control) には届かない" (-not (Test-Tcp $ctl.Host $ctl.Port 5000))
    if ($serverHp) {
        $s = Split-HostPort $serverHp
        Check "管理サーバ ($serverHp) には届く" (Test-Tcp $s.Host $s.Port 8000)
    } else {
        Note '-Server を付けていないので、管理サーバへの到達は確かめていない'
    }
    $n = Get-FilterCount
    Check 'WFP に sheepdog のフィルタが入っている' ($n -gt 0) "($n 本)"
}

if ($Phase -in 'Isolate', 'AfterReboot', 'Release', 'Recover', 'OffWithoutDriver') { Require-IsolatingDriver }

try {
switch ($Phase) {

'Install' {
    $sys = Join-Path $here 'sheepdog-sensor.sys'
    $inf = Join-Path $here 'sheepdog-sensor.inf'
    $cat = Join-Path $here 'sheepdog-sensor.cat'
    if (-not (Test-Path $sys)) { throw "無い: $sys" }
    Say ("入れるドライバ: 版 {0} / {1} バイト" -f (Get-Item $sys).VersionInfo.FileVersion, (Get-Item $sys).Length)
    if ((Test-Path $inf) -and (Test-Path $cat)) {
        Say 'Microsoft の署名が付いた一式として入れる (pnputil)'
        pnputil.exe /add-driver $inf /install | ForEach-Object { Note $_ }
        Check 'pnputil が成功' ($LASTEXITCODE -in 0, 3010, 259) "(終了コード $LASTEXITCODE)"
    } else {
        Say 'テスト署名で入れる (.inf / .cat が無いので)'
        if (((bcdedit /enum '{current}') -join "`n") -notmatch 'testsigning\s+Yes') {
            Say 'テスト署名モードが無効。 bcdedit /set testsigning on のあと再起動して、やり直す。' 'Yellow'; exit 1
        }
        $cn = 'CN=sheepdog-test'
        $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $cn } | Select-Object -First 1
        if (-not $cert) {
            $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $cn -CertStoreLocation Cert:\CurrentUser\My -KeyUsage DigitalSignature -HashAlgorithm SHA256
        }
        # Creating the certificate and importing it are separate steps, so that if the import failed in the
        # run that created it, the next run can import it again. Root is needed for the test signature check
        # below (「テスト署名」, Valid). TrustedPublisher is needed only when installing with pnputil; this
        # path installs with sc create and does not need it, so go on even if that import fails
        $cer = Join-Path $env:TEMP 'sheepdog-test.cer'
        foreach ($store in 'Root', 'TrustedPublisher') {
            if (Test-Path "Cert:\LocalMachine\$store\$($cert.Thumbprint)") { continue }
            Export-Certificate -Cert $cert -FilePath $cer | Out-Null
            try {
                Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
            } catch {
                # On a Windows where the store's key itself does not exist, Import-Certificate fails with "Access is denied". certutil creates the store as well
                Note "Import-Certificate ($store) が失敗: $($_.Exception.Message)。certutil で入れ直す"
                Invoke-Native { certutil.exe -f -addstore $store $cer } | Out-Null
            }
            if (-not (Test-Path "Cert:\LocalMachine\$store\$($cert.Thumbprint)")) {
                Note "テスト用の証明書を $store に取り込めなかった$(if ($store -eq 'TrustedPublisher') { ' (この道では要らないので続ける)' } else { ' (下の「テスト署名」が Valid にならない)' })"
            }
        }
        $sig = Set-AuthenticodeSignature -FilePath $sys -Certificate $cert -HashAlgorithm SHA256
        Check 'テスト署名' ($sig.Status -eq 'Valid') "($($sig.Status))"
        if ((Get-SvcState $svc) -eq 'ABSENT') {
            sc.exe create $svc type= filesys start= demand group= "FSFilter Activity Monitor" depend= FltMgr binPath= $sys | Out-Null
            $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
            New-Item -Path "$k\Instances\sheepdog-sensor Instance" -Force | Out-Null
            New-ItemProperty -Path "$k\Instances" -Name 'DefaultInstance' -Value 'sheepdog-sensor Instance' -PropertyType String -Force | Out-Null
            New-ItemProperty -Path "$k\Instances\sheepdog-sensor Instance" -Name 'Altitude' -Value '385200' -PropertyType String -Force | Out-Null
            New-ItemProperty -Path "$k\Instances\sheepdog-sensor Instance" -Name 'Flags' -Value 0 -PropertyType DWord -Force | Out-Null
        }
    }
    if ((Get-SvcState $svc) -ne 'RUNNING') {
        $startOut = @(sc.exe start $svc)
        Start-Sleep 2
        Wait-SvcState $svc 'RUNNING' 10
        # Keep the reason it could not be loaded (such as 577 for the signature)
        if ((Get-SvcState $svc) -ne 'RUNNING') { foreach ($l in ($startOut | Where-Object { "$_".Trim() })) { Note $l } }
    }
    Check 'ドライバが RUNNING (青い画面にならずに読み込めた)' ((Get-SvcState $svc) -eq 'RUNNING')
    $i = Show-DriverInfo
    $fileVer = (Get-Item $sys).VersionInfo.FileVersion
    Check 'GET_INFO が答え、版がファイルと同じ' ($i.Error -eq 0 -and $i.Version -eq $fileVer) "(ドライバ $($i.Version) / ファイル $fileVer)"
    if ($i.Error -eq 0 -and $i.Abi -ge 3) {
        Check 'ABI 3 から先: 切り離しの機能を名乗らない (features の下 3 ビットが 0)' (($i.Features -band 7) -eq 0) ("(features 0x{0:X})" -f $i.Features)
        Check 'ABI 3 から先: 切り離しの状態の欄が OFF' ($i.State -eq 'OFF' -and $i.Count -eq 0 -and -not $i.Persisted)
        if ($fileVer -eq '1.1.0.0') {
            Check '1.1.0.0: 設定・強制終了の制限・実際に起こした側の pid・モジュールの読み込みを名乗る (features 0x1F0)' ($i.Features -eq 0x1F0) ("(features 0x{0:X})" -f $i.Features)
        }
    } elseif ($i.Error -eq 0) {
        Check 'ABI 2: 切り離しの機能を名乗る' ($i.CanIsolate) ("(features 0x{0:X})" -f $i.Features)
    }
    # Windows cannot stop a .sys linked with /DRIVER:WDM (sc stop gives 1052, and it stays until a restart even after fltmc unload).
    # Reading the file is enough to tell, so check it here. The old 1.0.0.0 has the mark, so only add a note
    $wdm = Test-WdmMark $sys
    if ($null -eq $wdm) { Note '.sys のヘッダを読めなかったので、WDM の印は確かめていない' }
    elseif ([version]$fileVer -ge [version]'1.1.0.0') { Check '.sys に WDM の印が無い (あると Windows がドライバを止められない)' (-not $wdm) }
    elseif ($wdm) { Note 'この .sys には WDM の印がある。sc stop はエラー 1052 で断られ、fltmc unload のあとも再起動まで残る (Unload と Uninstall が NG になる)' }
    Check 'minifilter として見えている (fltmc)' (((fltmc.exe filters) -join "`n") -match $svc)
}

'Info' {
    Say "サービス: $svc = $(Get-SvcState $svc) / $agentSvc = $(Get-SvcState $agentSvc)"
    $i = Show-DriverInfo
    # An old driver (does not answer GET_INFO, error 1) "is there", so it is not NG. NG only when the device cannot be opened
    Check 'ドライバのデバイスを開ける (読み込まれている)' (-not ($i.Error -band 0x10000000)) $(if ($i.Error -band 0x10000000) { "(エラー $($i.Error -band 0xFFFFFFF))" } else { '' })
    $r = Get-Record
    Say "レジストリの記録: IsolateState = $($r.State) / IsolateConfig あり = $($r.HasConfig)"
    Say "WFP の sheepdog のフィルタ: $(Get-FilterCount) 本"
    try {
        $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        $hvci = $dg.SecurityServicesRunning -contains 2
        Say "メモリ整合性 (HVCI): $(if ($hvci) { '有効で動いている' } else { '動いていない' })  (SecurityServicesRunning = $($dg.SecurityServicesRunning -join ','))"
        if (-not $hvci) { Note 'HVCI が有効な PC で読み込めることは、有効にした VM でもう一度 Install から確かめる' }
    } catch { Say "メモリ整合性の状態を読めなかった: $_" 'Yellow' }
    Say "テスト署名モード: $(if (((bcdedit /enum '{current}') -join "`n") -match 'testsigning\s+Yes') { '有効' } else { '無効' })"
}

'Acl' {
    # A process that is not elevated must not be able to open the device. The result comes back in a file.
    $res = Join-Path $env:PUBLIC 'sd-acl-test.txt'
    $probeFile = Join-Path $env:PUBLIC 'sd-acl-probe.ps1'
    Remove-Item $res -Force -ErrorAction SilentlyContinue
    # Only opens it and sends no command. Tries three ways: read, write, and no access rights.
    $probe = @'
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class SdAclProbe {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    public static int Open(uint access) {
        IntPtr h = CreateFileW(@"\\.\sheepdogsensor", access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return Marshal.GetLastWin32Error();
        CloseHandle(h); return 0;
    }
}
"@
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$r = [SdAclProbe]::Open([uint32]2147483648); $w = [SdAclProbe]::Open(0x40000000); $z = [SdAclProbe]::Open(0)
"ADMIN=$admin READ=$r WRITE=$w NONE=$z" | Set-Content -Path "$env:PUBLIC\sd-acl-test.txt"
'@
    Set-Content -Path $probeFile -Value $probe -Encoding ASCII
    $runasOut = @(runas.exe /trustlevel:0x20000 "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $probeFile")
    # On a slow virtual machine, starting PowerShell and Add-Type take time. Wait up to 60 seconds for the result file
    for ($n = 0; $n -lt 120 -and -not (Test-Path $res); $n++) { Start-Sleep -Milliseconds 500 }
    Start-Sleep -Milliseconds 500
    if (-not (Test-Path $res)) { foreach ($l in ($runasOut | Where-Object { "$_".Trim() })) { Note "runas: $l" } }
    $t = if (Test-Path $res) { (Get-Content $res -Raw).Trim() } else { '' }
    if ($t -match '^ADMIN=False READ=(\d+) WRITE=(\d+) NONE=(\d+)') {
        # 0 = opened. 5 = access denied. 2 = no such device (the driver is not there, which does not count as "refused")
        Check '昇格していないプロセスはデバイスを開けない (読み取り・書き込み・権限なしのどれでもアクセス拒否 = 5)' `
            ($Matches[1] -eq '5' -and $Matches[2] -eq '5' -and $Matches[3] -eq '5') "($t)"
        Remove-Item $res, $probeFile -Force -ErrorAction SilentlyContinue
    } else {
        Say "昇格していないプロセスで確かめられなかった (結果: '$t')。" 'Yellow'
        Say '管理者でない利用者でサインインして、次を実行し、結果のファイルを見る (READ / WRITE / NONE が 5 なら開けていない):' 'Yellow'
        Say "  powershell -NoProfile -ExecutionPolicy Bypass -File $probeFile" 'Yellow'
        Say "  type $res" 'Yellow'
        $script:ng++
    }
    $i = Get-DriverInfo
    Check '管理者 (昇格済み) は開ける' ($i.Error -eq 0)
}

'Events' {
    # Cause the 7 kinds of events here and check that they arrive from the driver
    if ((Get-SvcState $svc) -ne 'RUNNING') { Say 'ドライバが動いていない。先に -Phase Install を実行する。' 'Yellow'; exit 1 }
    $null = Stop-AgentForTest
    $evs = New-Object System.Collections.ArrayList
    $script:drainErr = 0
    function Pull { $err = 0; foreach ($x in [SdDrv]::Drain(200, [ref]$err)) { [void]$evs.Add($x) }; if ($err -ne 0) { $script:drainErr = $err } }

    $err = 0; $old = [SdDrv]::Drain(200, [ref]$err)
    Check 'イベントを取り出せる (GET_EVENTS)' ($err -eq 0) "(エラー $err。溜まっていた $($old.Count) 件は捨てた)"
    $db = New-Object byte[] 4; $ret = 0
    $e = [SdDrv]::IoctlAs([SdDrv]::GENERIC_READ, [SdDrv]::GET_DROPPED, $null, $db, [ref]$ret)
    $dropped0 = [BitConverter]::ToUInt32($db, 0)
    Check '捨てた数を読める (GET_DROPPED)' ($e -eq 0 -and $ret -eq 4) "(エラー $e / これまでに $dropped0 件)"
    $e = [SdDrv]::Ioctl([SdDrv]::GET_EVENTS, $null, (New-Object byte[] 2080), [ref]$ret)
    Check '書き込みだけで開いたハンドルでは、イベントを取り出せない (エラー 5)' ($e -eq 5) "(エラー $e)"

    $me = [uint32]$PID
    $marker = 'sdtest' + (Get-Random -Minimum 100000 -Maximum 999999)
    Say "目印: $marker / このスクリプトの pid: $me"

    # 1) process creation, 3) thread creation (the parent creates the first thread), 4) opening a process
    $child = Start-Process -FilePath "$env:windir\System32\cmd.exe" -ArgumentList "/c echo $marker >nul & ping -n 6 127.0.0.1 >nul" -WindowStyle Hidden -PassThru
    $cpid = [uint32]$child.Id
    # The buffer holds 256 events by default. It overflows quickly on a PC where other processes are busy, so keep draining it while waiting
    Pull; Start-Sleep -Milliseconds 250; Pull; Start-Sleep -Milliseconds 250
    $o = [SdDrv]::OpenForRead($cpid)
    Note "子プロセス cmd.exe の pid: $cpid / メモリの読み取りの権限で開いた結果: $o (0 = 開けた)"
    Pull
    # 1b) start with a faked parent: this script starts it, naming another process (a ping it started itself) as the "parent"
    $info = Get-DriverInfo
    $fake = $null; $spid = [uint32]0; $serr = 0
    if ($info.Error -eq 0 -and $info.CreatorPid) {
        $fake = Start-Process -FilePath "$env:windir\System32\ping.exe" -ArgumentList '-n 8 127.0.0.1' -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 300
        $spid = [SdDrv]::SpawnWithParent([uint32]$fake.Id, "$env:windir\System32\cmd.exe /c echo $marker-spoof >nul", [ref]$serr)
        Note "親を偽って起こした cmd.exe の pid: $spid (エラー $serr) / 親として名指しした ping の pid: $($fake.Id)"
        Start-Sleep -Milliseconds 300
        Pull
    }
    # 6) file creation, 7) rename
    $f1 = Join-Path $env:TEMP "$marker.txt"; $f2name = "$marker-renamed.txt"
    Set-Content -Path $f1 -Value 'sheepdog driver test' -Encoding ASCII
    Rename-Item -Path $f1 -NewName $f2name
    Pull
    # 5) writing a registry value (a watched location: ...\CurrentVersion\Run)
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    New-ItemProperty -Path $run -Name $marker -Value 'sheepdog driver test' -PropertyType String -Force | Out-Null
    Remove-ItemProperty -Path $run -Name $marker -ErrorAction SilentlyContinue
    Pull
    # 2) process exit
    $exited = $false
    for ($n = 0; $n -lt 80 -and -not $exited; $n++) { $exited = $child.WaitForExit(250); Pull }
    Start-Sleep -Milliseconds 500
    Pull
    Remove-Item (Join-Path $env:TEMP $f2name) -Force -ErrorAction SilentlyContinue

    Check '取り出しの途中で失敗していない' ($script:drainErr -eq 0) "(エラー $($script:drainErr))"
    $byKind = $evs | Group-Object Kind | Sort-Object { [int]$_.Name } | ForEach-Object { "種類 $($_.Name) = $($_.Count) 件" }
    Say "届いたイベント: 全部で $($evs.Count) 件 ($($byKind -join '、'))"

    $pc = @($evs | Where-Object { $_.Kind -eq 1 -and $_.Pid -eq $cpid })
    Check '1 プロセスの生成が届く' ($pc.Count -ge 1)
    if ($pc.Count -ge 1) {
        Check '  実行ファイルの場所が \cmd.exe で終わる' ($pc[0].Image -like '*\cmd.exe') "($($pc[0].Image))"
        Check '  コマンドラインに目印が入っている' ($pc[0].Cmdline -like "*$marker*") "($($pc[0].Cmdline))"
        Check '  親の pid がこのスクリプト' ($pc[0].Ppid -eq $me) "(親 $($pc[0].Ppid))"
        if ($info.Error -eq 0 -and $info.CreatorPid) {
            Check '  実際に起こした側の pid (extra) もこのスクリプト' ($pc[0].Extra -eq $me) "(起こした側 $($pc[0].Extra))"
        }
    }
    if ($fake) {
        $sp = @($evs | Where-Object { $_.Kind -eq 1 -and $_.Pid -eq $spid })
        Check '1b 親を偽った起動が届く' ($spid -ne 0 -and $sp.Count -ge 1) "(起こせたか: エラー $serr)"
        if ($sp.Count -ge 1) {
            Check '  親の欄は、名指しした相手 (ping) になっている' ($sp[0].Ppid -eq [uint32]$fake.Id) "(親 $($sp[0].Ppid))"
            Check '  実際に起こした側の欄は、このスクリプトになっている (偽りを見抜ける)' ($sp[0].Extra -eq $me) "(起こした側 $($sp[0].Extra))"
        }
        Stop-Process -Id $fake.Id -Force -ErrorAction SilentlyContinue
    } elseif ($info.Error -eq 0) { Note 'この版のドライバは、実際に起こした側の pid を知らせない (features に 0x80 が無い)。確かめていない' }
    Check '2 プロセスの終了が届く' ($exited -and @($evs | Where-Object { $_.Kind -eq 2 -and $_.Pid -eq $cpid }).Count -ge 1)
    Check '3 ほかのプロセスへのスレッド作成が届く (子の最初のスレッド。作った側 = このスクリプト)' `
        (@($evs | Where-Object { $_.Kind -eq 3 -and $_.Pid -eq $cpid -and $_.Extra -eq $me }).Count -ge 1)
    Check '4 プロセスを開く操作が届く (開かれた側 = 子、開いた側 = このスクリプト、メモリの読み取りの権限つき)' `
        (@($evs | Where-Object { $_.Kind -eq 4 -and $_.Pid -eq $cpid -and $_.Extra -eq $me -and ($_.Access -band 0x10) }).Count -ge 1)
    $rg = @($evs | Where-Object { $_.Kind -eq 5 -and $_.Cmdline -eq $marker })
    Check '5 レジストリの値の書き込みが届く (値の名前 = 目印)' ($rg.Count -ge 1)
    if ($rg.Count -ge 1) {
        Check '  キーの場所が \CurrentVersion\Run で終わり、pid がこのスクリプト' ($rg[0].Image -like '*\CurrentVersion\Run' -and $rg[0].Pid -eq $me) "($($rg[0].Image))"
    }
    $fc = @($evs | Where-Object { $_.Kind -eq 6 -and $_.Image -like "*\$marker.txt" })
    Check '6 ファイルの作成が届く' ($fc.Count -ge 1 -and $fc[0].Pid -eq $me) "($(if ($fc.Count) { $fc[0].Image }))"
    $fr = @($evs | Where-Object { $_.Kind -eq 7 -and $_.Image -like "*\$f2name" })
    Check '7 ファイルの名前の変更が届く (新しい名前)' ($fr.Count -ge 1 -and $fr[0].Pid -eq $me) "($(if ($fr.Count) { $fr[0].Image }))"
    Check '知らない種類のイベントが混ざっていない (1 から 7 だけ。モジュールの読み込み = 種類 8 は、頼むまで届かない)' (@($evs | Where-Object { $_.Kind -lt 1 -or $_.Kind -gt 7 }).Count -eq 0)
    Check '同じプロセスの中でのスレッド作成は届かない (作った側と作られた側が同じものが無い)' `
        (@($evs | Where-Object { $_.Kind -eq 3 -and $_.Pid -eq $_.Extra }).Count -eq 0)
    $e = [SdDrv]::IoctlAs([SdDrv]::GENERIC_READ, [SdDrv]::GET_DROPPED, $null, $db, [ref]$ret)
    $lost = [BitConverter]::ToUInt32($db, 0) - $dropped0
    Note "捨てた数 (置き場があふれた回数の合計): $([BitConverter]::ToUInt32($db, 0)) 件 / この確認の間に増えた分: $lost 件"
    if ($lost -gt 0) {
        Say "この確認の間に、置き場があふれて $lost 件を取りこぼした。上で届かなかった種類があれば、取りこぼしのせいかもしれない。" 'Yellow'
        Say 'ほかのプログラムを閉じて、もう一度 -Phase Events を実行する。' 'Yellow'
    }
    Restore-Agent
}

'Config' {
    # Configuration commands: which kinds to report, the access rights for process opens, the buffer size, the watched registry locations
    $i = Show-DriverInfo
    if ($i.Error -ne 0) { Say 'ドライバに聞けない。先に -Phase Install を実行する。' 'Yellow'; exit 1 }
    if (-not $i.CanConfig) { Say "この版のドライバ ($($i.Version)) は設定の命令を持たない。何もせずに終わる。" 'Yellow'; exit 3 }
    $null = Stop-AgentForTest
    $me = [uint32]$PID
    $child = $null
    $marker = 'sdcfg' + (Get-Random -Minimum 100000 -Maximum 999999)
    # The event saying that this script opened the child "with the read right and without the write right"
    $readOnlyOpen = { param($x, $target) $x.Kind -eq 4 -and $x.Pid -eq $target -and $x.Extra -eq $me -and ($x.Access -band 0x10) -and -not ($x.Access -band 0x20) }
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $testKey = 'HKCU:\Software\SheepdogDriverTest'
    function Drain-All { $err = 0; , @([SdDrv]::Drain(200, [ref]$err)) }

    $c0 = Get-DriverConfig
    Check '設定を読める (GET_CONFIG)' ($c0.Error -eq 0)
    if ($c0.Error -ne 0) { Restore-Agent; break }
    Say ("今の設定: 種類 0x{0:X} / 権限 0x{1:X} / 置き場 {2} 件 / 受けた回数 {3}" -f $c0.EventMask, $c0.AccessMask, $c0.Ring, $c0.Generation)
    $k0 = Get-DriverRegKeys
    Check '見張る場所の一覧を読める (GET_REG_KEYS)' ($k0.Error -eq 0) "($($k0.Count) 件)"
    if ($k0.Error -ne 0) { Restore-Agent; break }
    if ($c0.Generation -eq 0) {
        Check '設定を一度も受けていないとき、既定 (種類 0x7F、権限 0x7A、置き場 256 件、場所 16 個)' `
            ($c0.EventMask -eq 0x7F -and $c0.AccessMask -eq 0x7A -and $c0.Ring -eq 256 -and $k0.Count -eq 16)
    } else { Note '設定をすでに受けている (受けた回数が 0 でない) ので、既定の値は確かめていない。確かめるなら、ドライバを起こし直してからこの Phase を実行する' }
    Check 'GET_INFO の「設定を受けた回数」が GET_CONFIG と同じ' ($i.ConfigGeneration -eq $c0.Generation)

    # Values that cannot be accepted are refused and change nothing
    # A driver that has module loads "knows" kind 8 (0x80) and flag 0x1. Send the next one up
    $unknownKind = if ($i.ImageLoad) { 0x17F } else { 0xFF }
    $unknownFlag = if ($i.ImageLoad) { 2 } else { 1 }
    $e = Set-DriverConfig $unknownKind $c0.AccessMask $c0.Ring;      Check ('知らない種類のビット (0x{0:X}) はエラー 50' -f $unknownKind) ($e -eq 50) "(エラー $e)"
    $e = Set-DriverConfig $c0.EventMask $c0.AccessMask $c0.Ring $unknownFlag; Check "知らない印 (flags $unknownFlag) はエラー 50" ($e -eq 50) "(エラー $e)"
    $e = Set-DriverConfig $c0.EventMask $c0.AccessMask 255;  Check '置き場 255 件はエラー 87' ($e -eq 87) "(エラー $e)"
    $e = Set-DriverConfig $c0.EventMask $c0.AccessMask 8193; Check '置き場 8193 件はエラー 87' ($e -eq 87) "(エラー $e)"
    $ret = 0
    $e = [SdDrv]::Ioctl([SdDrv]::SET_CONFIG, (New-Object byte[] 16), $null, [ref]$ret); Check '短すぎる設定はエラー 87' ($e -eq 87) "(エラー $e)"
    $e = [SdDrv]::IoctlAs([SdDrv]::GENERIC_READ, [SdDrv]::SET_CONFIG, (New-ConfigBytes 0 0 256), $null, [ref]$ret)
    Check '読み取りだけで開いたハンドルでは設定を送れない (エラー 5)' ($e -eq 5) "(エラー $e)"
    foreach ($bad in @(
            @{ What = '場所が 0 件'; Bytes = (New-RegKeysBytes @('\x') 0) },
            @{ What = '場所が 65 件'; Bytes = (New-RegKeysBytes @('\x') 65) },
            @{ What = '空の文字列'; Bytes = (New-RegKeysBytes @('\ok', '')) },
            @{ What = '終わりの印が無い (128 文字ちょうど)'; Bytes = (New-RegKeysBytes @('x' * 128)) })) {
        $e = [SdDrv]::Ioctl([SdDrv]::SET_REG_KEYS, $bad.Bytes, $null, [ref]$ret)
        Check "見張る場所の一覧: $($bad.What) はエラー 87" ($e -eq 87) "(エラー $e)"
    }
    $c = Get-DriverConfig; $k = Get-DriverRegKeys
    Check '断ったあと、何も変わっていない' ($c.Generation -eq $c0.Generation -and $c.EventMask -eq $c0.EventMask -and $c.Flags -eq $c0.Flags -and $c.Ring -eq $c0.Ring -and $k.Count -eq $k0.Count)

    try {
        # 1) turning kinds on and off: turn off only file creation (6). Renames (7) still arrive
        $e = Set-DriverConfig 0x5F 0x7A 1024
        Check '設定できる (ファイルの作成を切、置き場 1024 件)' ($e -eq 0) "(エラー $e)"
        $c = Get-DriverConfig
        Check '読み直すと、送った値になっている' ($c.EventMask -eq 0x5F -and $c.AccessMask -eq 0x7A -and $c.Ring -eq 1024)
        Check '受けた回数が 1 つ増えた' ($c.Generation -eq $c0.Generation + 1)
        Check 'GET_INFO の「設定を受けた回数」も同じ' ((Get-DriverInfo).ConfigGeneration -eq $c.Generation)
        $null = Drain-All
        $f1 = Join-Path $env:TEMP "$marker.txt"; $f2name = "$marker-renamed.txt"
        Set-Content -Path $f1 -Value 'sheepdog driver test' -Encoding ASCII
        Rename-Item -Path $f1 -NewName $f2name
        Start-Sleep -Milliseconds 300
        $evs = Drain-All
        Remove-Item (Join-Path $env:TEMP $f2name) -Force -ErrorAction SilentlyContinue
        Check '切った種類 (6 ファイルの作成) は 1 件も届かない' (@($evs | Where-Object { $_.Kind -eq 6 }).Count -eq 0)
        Check '切っていない種類 (7 名前の変更) は届く' (@($evs | Where-Object { $_.Kind -eq 7 -and $_.Image -like "*\$f2name" }).Count -ge 1)

        # 2) access rights: an open with only memory read (0x10) arrives by default, and does not arrive when the mask is only write (0x20)
        $child = Start-Process -FilePath "$env:windir\System32\ping.exe" -ArgumentList '-n 60 127.0.0.1' -WindowStyle Hidden -PassThru
        $cpid = [uint32]$child.Id
        Start-Sleep -Milliseconds 500
        $null = Set-DriverConfig 0x7F 0x7A 1024
        $null = Drain-All
        $null = [SdDrv]::OpenForRead($cpid); Start-Sleep -Milliseconds 300
        $evs = Drain-All
        Check '既定の権限: 読み取りだけで開く操作が届く' (@($evs | Where-Object { & $readOnlyOpen $_ $cpid }).Count -ge 1)
        $null = Set-DriverConfig 0x7F 0x20 1024
        $null = Drain-All
        $null = [SdDrv]::OpenForRead($cpid); Start-Sleep -Milliseconds 300
        $evs = Drain-All
        Check '権限を書き込みだけにすると、読み取りだけで開く操作は届かない' (@($evs | Where-Object { & $readOnlyOpen $_ $cpid }).Count -eq 0)
        Check '  届いた「開く操作」は、どれも書き込みの権限を求めたもの' (@($evs | Where-Object { $_.Kind -eq 4 -and -not ($_.Access -band 0x20) }).Count -eq 0)
        Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
        $null = Set-DriverConfig 0x7F 0x7A 1024

        # 3) watched locations: after the list is replaced, the new location arrives and the previous one (Run) does not
        $e = [SdDrv]::Ioctl([SdDrv]::SET_REG_KEYS, (New-RegKeysBytes @('\Software\SheepdogDriverTest')), $null, [ref]$ret)
        Check '見張る場所の一覧を入れ替えられる' ($e -eq 0) "(エラー $e)"
        $k = Get-DriverRegKeys
        Check '読み直すと、送った 1 件になっている' ($k.Count -eq 1 -and $k.Keys[0] -eq '\Software\SheepdogDriverTest')
        $null = Drain-All
        if (-not (Test-Path $testKey)) { New-Item -Path $testKey -Force | Out-Null }
        New-ItemProperty -Path $testKey -Name $marker -Value 'x' -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $run -Name $marker -Value 'x' -PropertyType String -Force | Out-Null
        Remove-ItemProperty -Path $run -Name $marker -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
        $evs = Drain-All
        Check '新しい場所への書き込みが届く (大文字小文字は区別しない)' (@($evs | Where-Object { $_.Kind -eq 5 -and $_.Cmdline -eq $marker -and $_.Image -like '*\Software\SheepdogDriverTest' }).Count -ge 1)
        Check '一覧から外れた場所 (Run) への書き込みは届かない' (@($evs | Where-Object { $_.Kind -eq 5 -and $_.Cmdline -eq $marker -and $_.Image -like '*\CurrentVersion\Run' }).Count -eq 0)
    } finally {
        # Go back to the configuration and the list from before the start (the list is sent back as the same bytes that were read)
        if ($child) { Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue }
        Remove-Item -Path $testKey -Recurse -Force -ErrorAction SilentlyContinue
        $e1 = [SdDrv]::Ioctl([SdDrv]::SET_REG_KEYS, $k0.Raw, $null, [ref]$ret)
        $e2 = Set-DriverConfig $c0.EventMask $c0.AccessMask $c0.Ring
        Check '始める前の設定と一覧に戻せた' ($e1 -eq 0 -and $e2 -eq 0) "(エラー $e1 / $e2)"
    }
    $c = Get-DriverConfig; $k = Get-DriverRegKeys
    Check '戻したあと、設定と一覧が始める前と同じ' ($c.EventMask -eq $c0.EventMask -and $c.AccessMask -eq $c0.AccessMask -and $c.Ring -eq $c0.Ring -and $k.Count -eq $k0.Count -and (($k.Keys -join '|') -eq ($k0.Keys -join '|')))
    $null = Drain-All
    New-ItemProperty -Path $run -Name $marker -Value 'x' -PropertyType String -Force | Out-Null
    Remove-ItemProperty -Path $run -Name $marker -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    $evs = Drain-All
    if ($k0.Keys -contains '\CurrentVersion\Run') {
        Check '戻したあと、Run への書き込みがまた届く' (@($evs | Where-Object { $_.Kind -eq 5 -and $_.Cmdline -eq $marker }).Count -ge 1)
    }
    Note '設定はドライバの中にだけある。ドライバを止めて起こし直すと既定に戻る (-Phase Unload のあと -Phase Config を実行すると、既定の確認が通る)'
    Restore-Agent
}

'Image' {
    # Loads of modules (EXE, DLL, driver). Off by default. They arrive when the configuration asks for them. Can be limited to drivers
    $i = Show-DriverInfo
    if ($i.Error -ne 0) { Say 'ドライバに聞けない。先に -Phase Install を実行する。' 'Yellow'; exit 1 }
    if (-not $i.ImageLoad) { Say "この版のドライバ ($($i.Version)) は、モジュールの読み込みを知らせない (features に 0x100 が無い)。何もせずに終わる。" 'Yellow'; exit 3 }
    $null = Stop-AgentForTest
    $marker = 'sdimg' + (Get-Random -Minimum 100000 -Maximum 999999)
    function Drain-All { $err = 0; , @([SdDrv]::Drain(400, [ref]$err)) }
    # Starts one child and keeps draining until it ends (once loads are asked for, those of the whole PC come in)
    function Run-Child([string]$exe = "$env:windir\System32\cmd.exe") {
        $all = New-Object System.Collections.ArrayList
        $c = Start-Process -FilePath $exe -ArgumentList "/c echo $marker >nul & ping -n 2 127.0.0.1 >nul" -WindowStyle Hidden -PassThru
        for ($n = 0; $n -lt 14; $n++) { foreach ($x in (Drain-All)) { [void]$all.Add($x) }; Start-Sleep -Milliseconds 200 }
        $null = $c.WaitForExit(5000)
        foreach ($x in (Drain-All)) { [void]$all.Add($x) }
        [pscustomobject]@{ Pid = [uint32]$c.Id; Events = $all }
    }
    # Causes one driver load: stops and starts Windows' Beep driver (a harmless driver that can be stopped)
    function Reload-Beep {
        $all = New-Object System.Collections.ArrayList
        $before = Get-SvcState 'beep'
        if ($before -eq 'ABSENT') { return [pscustomobject]@{ Tried = $false; Why = 'Beep ドライバが無い'; Events = $all } }
        if ($before -eq 'RUNNING') { $null = Invoke-Native { sc.exe stop beep }; Wait-SvcState 'beep' 'STOPPED' 10 }
        if ((Get-SvcState 'beep') -ne 'STOPPED') { return [pscustomobject]@{ Tried = $false; Why = 'Beep ドライバを止められない'; Events = $all } }
        $null = Drain-All
        $null = Invoke-Native { sc.exe start beep }; Wait-SvcState 'beep' 'RUNNING' 10
        Start-Sleep -Milliseconds 500
        foreach ($x in (Drain-All)) { [void]$all.Add($x) }
        [pscustomobject]@{ Tried = ((Get-SvcState 'beep') -eq 'RUNNING'); Why = 'Beep ドライバを起こせない'; Events = $all }
    }
    $db = New-Object byte[] 4; $ret = 0
    $null = [SdDrv]::IoctlAs([SdDrv]::GENERIC_READ, [SdDrv]::GET_DROPPED, $null, $db, [ref]$ret)
    $dropped0 = [BitConverter]::ToUInt32($db, 0)

    $c0 = Get-DriverConfig
    Check '設定を読める (GET_CONFIG)' ($c0.Error -eq 0)
    if ($c0.Error -ne 0) { Restore-Agent; break }
    Say ("今の設定: 種類 0x{0:X} / 印 0x{1:X} / 置き場 {2} 件 / 受けた回数 {3}" -f $c0.EventMask, $c0.Flags, $c0.Ring, $c0.Generation)
    if ($c0.Generation -eq 0) { Check '設定を一度も受けていないとき、読み込みは切 (種類の 0x80 が立っていない、印 0)' (-not ($c0.EventMask -band 0x80) -and $c0.Flags -eq 0) }

    try {
        # 0) while off: not a single one arrives
        $null = Drain-All
        if (-not ($c0.EventMask -band 0x80)) {
            $r = Run-Child
            Check '頼む前は、読み込み (種類 8) が 1 件も届かない' (@($r.Events | Where-Object { $_.Kind -eq 8 }).Count -eq 0) "(子の pid $($r.Pid)、ほかの種類は $($r.Events.Count) 件)"
        }

        # 1) ask for all loads. There are many, so set the buffer to its limit (8192 events)
        $e = Set-DriverConfig ($c0.EventMask -bor 0x80) $c0.AccessMask 8192 0
        Check '読み込みを頼める (種類に 0x80 を足す)' ($e -eq 0) "(エラー $e)"
        $c = Get-DriverConfig
        Check '読み直すと、頼んだとおりになっている' (($c.EventMask -band 0x80) -and $c.Flags -eq 0 -and $c.Ring -eq 8192 -and $c.Generation -eq $c0.Generation + 1)
        $null = Drain-All
        $r = Run-Child
        $img = @($r.Events | Where-Object { $_.Kind -eq 8 })
        $mine = @($img | Where-Object { $_.Pid -eq $r.Pid })
        Say "届いた読み込み: 全部で $($img.Count) 件 / 起こした子 (pid $($r.Pid)) の分 $($mine.Count) 件"
        Check '子の読み込みが届く (3 件以上)' ($mine.Count -ge 3)
        Check '  子の実行ファイル (\cmd.exe) が入っている' (@($mine | Where-Object { $_.Image -like '*\cmd.exe' }).Count -ge 1)
        Check '  子の DLL (\ntdll.dll) が入っている' (@($mine | Where-Object { $_.Image -like '*\ntdll.dll' }).Count -ge 1)
        Check '  子の分に「ドライバ」の印 (0x100) が付いたものは無い' (@($mine | Where-Object { $_.Access -band 0x100 }).Count -eq 0)
        Check '  ほかの欄 (親、起こした側、コマンドライン) は空' (@($mine | Where-Object { $_.Ppid -ne 0 -or $_.Extra -ne 0 -or $_.Cmdline -ne '' }).Count -eq 0)
        foreach ($m in ($mine | Select-Object -First 4)) { Note ("{0}  (印 0x{1:X}、署名の水準 {2})" -f $m.Image, $m.Access, (($m.Access -shr 12) -band 0xF)) }
        Note "名前が空の読み込み: $(@($img | Where-Object { $_.Image -eq '' }).Count) 件 (Windows が名前を渡さないことがある)"
        $b = Reload-Beep
        if ($b.Tried) {
            $bd = @($b.Events | Where-Object { $_.Kind -eq 8 -and $_.Image -like '*beep.sys' })
            Check 'ドライバの読み込み (beep.sys) が届く' ($bd.Count -ge 1)
            if ($bd.Count -ge 1) { Check '  pid が 0 で、「ドライバ」の印 (0x100) が付いている' ($bd[0].Pid -eq 0 -and ($bd[0].Access -band 0x100)) ("(pid {0}、印 0x{1:X}、{2})" -f $bd[0].Pid, $bd[0].Access, $bd[0].Image) }
        } else { Note "ドライバの読み込みを起こせなかった ($($b.Why))。届くことは確かめていない" }

        # 1b) do loads of a 32-bit program (WOW64) arrive too? The driver registers with PsSetLoadImageNotifyRoutine
        #     (not the Ex one). Microsoft's documentation does not say whether this registration reports loads of "programs of a different type than Windows"
        $wow = "$env:windir\SysWOW64\cmd.exe"
        if (Test-Path -LiteralPath $wow) {
            $null = Drain-All
            $r32 = Run-Child $wow
            $m32 = @($r32.Events | Where-Object { $_.Kind -eq 8 -and $_.Pid -eq $r32.Pid })
            Say "32 ビットの子 (pid $($r32.Pid)) の読み込み: $($m32.Count) 件"
            Check '32 ビットの子の読み込みが届く (\SysWOW64\ のものが入っている)' (@($m32 | Where-Object { $_.Image -like '*\SysWOW64\*' }).Count -ge 1)
            foreach ($m in ($m32 | Select-Object -First 6)) { Note ("{0}  (印 0x{1:X})" -f $m.Image, $m.Access) }
        } else { Note "32 ビットの cmd.exe ($wow) が無い。32 ビットのプログラムの読み込みが届くことは確かめていない" }

        # 2) limit to drivers only (flag 0x1)
        $e = Set-DriverConfig ($c0.EventMask -bor 0x80) $c0.AccessMask 8192 1
        Check 'ドライバだけに絞れる (印 0x1)' ($e -eq 0) "(エラー $e)"
        $c = Get-DriverConfig
        Check '読み直すと、印が 0x1' ($c.Flags -eq 1)
        $null = Drain-All
        $r = Run-Child
        $img = @($r.Events | Where-Object { $_.Kind -eq 8 })
        Check '絞ったあと、子 (ふつうのプログラム) の読み込みは 1 件も届かない' (@($img | Where-Object { $_.Pid -eq $r.Pid }).Count -eq 0)
        Check '絞ったあと届く読み込みは、どれも「ドライバ」の印つき' (@($img | Where-Object { -not ($_.Access -band 0x100) }).Count -eq 0) "($($img.Count) 件)"
        Check '絞っても、ほかの種類 (プロセスの生成) は届く' (@($r.Events | Where-Object { $_.Kind -eq 1 -and $_.Pid -eq $r.Pid }).Count -ge 1)
        $b = Reload-Beep
        if ($b.Tried) {
            Check '絞ったあとも、ドライバの読み込み (beep.sys) は届く' (@($b.Events | Where-Object { $_.Kind -eq 8 -and $_.Image -like '*beep.sys' -and ($_.Access -band 0x100) }).Count -ge 1)
        } else { Note "ドライバの読み込みを起こせなかった ($($b.Why))。絞ったあと届くことは確かめていない" }

        # 3) an unknown flag is refused and changes nothing
        $e = Set-DriverConfig ($c0.EventMask -bor 0x80) $c0.AccessMask 8192 3
        $c2 = Get-DriverConfig
        Check '知らない印 (0x2) が混ざるとエラー 50 で、何も変わらない' ($e -eq 50 -and $c2.Flags -eq 1 -and $c2.Generation -eq $c.Generation) "(エラー $e)"
    } finally {
        $e2 = Set-DriverConfig $c0.EventMask $c0.AccessMask $c0.Ring $c0.Flags
        Check '始める前の設定に戻せた' ($e2 -eq 0) "(エラー $e2)"
        if ((Get-SvcState 'beep') -eq 'STOPPED') { $null = Invoke-Native { sc.exe start beep } }
    }
    $c = Get-DriverConfig
    Check '戻したあと、設定が始める前と同じ' ($c.EventMask -eq $c0.EventMask -and $c.Flags -eq $c0.Flags -and $c.Ring -eq $c0.Ring)
    if (-not ($c0.EventMask -band 0x80)) {
        $null = Drain-All
        $r = Run-Child
        Check '戻したあと、読み込みはまた届かない' (@($r.Events | Where-Object { $_.Kind -eq 8 }).Count -eq 0)
    }
    $null = [SdDrv]::IoctlAs([SdDrv]::GENERIC_READ, [SdDrv]::GET_DROPPED, $null, $db, [ref]$ret)
    Note "この確認の間に、置き場があふれて捨てた数: $([BitConverter]::ToUInt32($db, 0) - $dropped0) 件 (読み込みを全部頼むと、あふれやすい)"
    Restore-Agent
}

'Kill' {
    if ((Get-SvcState $svc) -ne 'RUNNING') { Say 'ドライバが動いていない。先に -Phase Install を実行する。' 'Yellow'; exit 1 }
    $ret = 0
    $victim = Start-Process -FilePath "$env:windir\System32\ping.exe" -ArgumentList '-n 60 127.0.0.1' -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 500
    Check '止める相手 (自分で起こした ping.exe) が動いている' (-not $victim.HasExited) "(pid $($victim.Id))"
    Check '  この相手は Windows に保護されていない' ([SdDrv]::Protection([uint32]$victim.Id) -eq 0)
    $e = [SdDrv]::Ioctl([SdDrv]::KILL, [BitConverter]::GetBytes([uint32]$victim.Id), $null, [ref]$ret)
    Check 'KILL が成功' ($e -eq 0) "(エラー $e)"
    Check '相手が終わった' ($victim.WaitForExit(5000))
    $e = [SdDrv]::Ioctl([SdDrv]::KILL, [BitConverter]::GetBytes([uint32]$victim.Id), $null, [ref]$ret)
    Check 'もう居ない pid への KILL は失敗する' ($e -ne 0) "(エラー $e)"
    $e = [SdDrv]::Ioctl([SdDrv]::KILL, [BitConverter]::GetBytes([uint32]4), $null, [ref]$ret)
    Check 'pid 4 (System) への KILL をエラー 5 で断る' ($e -eq 5) "(エラー $e)"
    $e = [SdDrv]::Ioctl([SdDrv]::KILL, [BitConverter]::GetBytes([uint32]0), $null, [ref]$ret)
    Check 'pid 0 への KILL をエラー 5 で断る' ($e -eq 5) "(エラー $e)"
    $e = [SdDrv]::Ioctl([SdDrv]::KILL, (New-Object byte[] 2), $null, [ref]$ret)
    Check '短すぎる KILL はエラー 87' ($e -eq 87) "(エラー $e)"
    $e = [SdDrv]::IoctlAs([SdDrv]::GENERIC_READ, [SdDrv]::KILL, [BitConverter]::GetBytes([uint32]0), $null, [ref]$ret)
    Check '読み取りだけで開いたハンドルでは KILL を送れない (エラー 5)' ($e -eq 5) "(エラー $e)"
    # A process protected by Windows (PP / PPL) is refused, whoever asks
    $i = Get-DriverInfo
    if ($i.Error -eq 0 -and $i.KillGuard) {
        # Only use targets that do not crash Windows even if they do stop (Defender, Security Center, the licensing service)
        $prot = $null; $unreadable = @()
        foreach ($n in 'MsMpEng', 'MpDefenderCoreService', 'NisSrv', 'SecurityHealthService', 'SgrmBroker', 'sppsvc') {
            foreach ($p in @(Get-Process -Name $n -ErrorAction SilentlyContinue)) {
                $lv = [SdDrv]::Protection([uint32]$p.Id)
                if ($lv -gt 0) { $prot = [pscustomobject]@{ Id = $p.Id; Name = $p.ProcessName; Level = $lv }; break }
                if ($lv -lt 0) { $unreadable += $p.ProcessName }
            }
            if ($prot) { break }
        }
        if (-not $prot) {
            if ($unreadable) { Say "保護の度合いを読めなかった: $($unreadable -join ', ')。相手にしない。" 'Yellow' }
            Say '保護されたプロセスで、止まっても Windows が落ちないもの (Defender など) が見つからない。' 'Yellow'
            Note '保護されたプロセスを断ることは確かめていない。Microsoft Defender が動いている仮想マシンで確かめる'
            $script:ng++
        } else {
            Say ("保護されたプロセス ({0}、pid {1}、保護 0x{2:X2}) への KILL を送る。断れなければ、このプロセスが止まる (Windows は落ちない)。" -f $prot.Name, $prot.Id, $prot.Level)
            $e = [SdDrv]::Ioctl([SdDrv]::KILL, [BitConverter]::GetBytes([uint32]$prot.Id), $null, [ref]$ret)
            Check '保護されたプロセスへの KILL をエラー 5 で断る' ($e -eq 5) "(エラー $e)"
            Start-Sleep -Milliseconds 500
            Check '  相手は動いたまま' ([bool](Get-Process -Id $prot.Id -ErrorAction SilentlyContinue))
        }
    } else {
        Note 'この版のドライバは、保護されたプロセスへの KILL を断らない (features に 0x40 が無い)。断ることは確かめていない'
    }
    if ($TryCritical) {
        $cs = Get-Process -Name csrss -ErrorAction SilentlyContinue | Sort-Object Id | Select-Object -First 1
        if (-not $cs) { Say 'csrss が見つからない。' 'Yellow'; $script:ng++ }
        else {
            Say "止めると Windows ごと落ちるプロセス (csrss、pid $($cs.Id)) への KILL を送る。断れなければ、ここで青い画面になる。" 'Yellow'
            Add-Content -Path $log -Value '     (この行のあとに結果が無ければ、青い画面になった)' -Encoding UTF8
            $e = [SdDrv]::Ioctl([SdDrv]::KILL, [BitConverter]::GetBytes([uint32]$cs.Id), $null, [ref]$ret)
            Check 'csrss への KILL をエラー 5 で断る (Windows は落ちていない)' ($e -eq 5) "(エラー $e)"
        }
    } else {
        Note 'csrss を断ることは確かめていない。チェックポイントを作ってから -Phase Kill -TryCritical'
    }
}

'StaleRecord' {
    # A version that does not isolate must not isolate even if the record of an earlier version (1.0.2.0) is left
    $i = Show-DriverInfo
    if ($i.Error -ne 0) { Say 'ドライバに聞けない。先に -Phase Install を実行する。' 'Yellow'; exit 1 }
    if ($i.CanIsolate) {
        Say "この版のドライバ ($($i.Version)) は記録から切り離しを戻す版。この Phase は、切り離しをしない版 (1.1.0.0 から) のためのもの。何もせずに終わる。" 'Yellow'
        exit 3
    }
    $ctl = Split-HostPort $Control
    $null = Stop-AgentForTest
    Check "始める前: 外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
    if (-not (Test-Path $paramKey)) { New-Item -Path $paramKey -Force | Out-Null }
    $script:staleRecordPlaced = $true
    New-ItemProperty -Path $paramKey -Name 'IsolateState' -Value 1 -PropertyType DWord -Force | Out-Null
    Say '前の版の記録を置いた (IsolateState = 1)。ドライバを止めて、起こし直す。'
    sc.exe stop $svc | ForEach-Object { if ("$_".Trim()) { Note $_ } }
    Wait-SvcState $svc 'STOPPED'
    $st = Get-SvcState $svc
    # If the driver does not stop, it does not read the record again. The checks below may pass, but they would prove nothing
    Check 'ドライバが STOPPED (止まらないと、起こし直しにならない)' ($st -eq 'STOPPED') "($st)"
    sc.exe start $svc | Out-Null
    Wait-SvcState $svc 'RUNNING'
    Check 'ドライバが RUNNING' ((Get-SvcState $svc) -eq 'RUNNING')
    $i = Show-DriverInfo
    Check '記録があっても、状態の欄は OFF' ($i.Error -eq 0 -and $i.State -eq 'OFF')
    Check '記録があっても、WFP に sheepdog のフィルタが無い' ((Get-FilterCount) -eq 0)
    Check "記録があっても、外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
    Note "ドライバは記録に触らない。いまの値: IsolateState = $((Get-Record).State)"
    Remove-StaleRecord
    Check '置いた記録を消した' ($null -eq (Get-Record).State)
    Restore-Agent
}

'Isolate' {
    if (-not $Server) { throw '-Server <host:port> (切り離し中も届くべき相手) を付ける' }
    $eps = @(Resolve-Endpoints $Server)
    $s = Split-HostPort $Server; $ctl = Split-HostPort $Control
    Say "通す相手: $Server -> $(($eps | ForEach-Object { $_.Address }) -join ', ')"
    Check '切り離す前: 管理サーバに届く' (Test-Tcp $s.Host $s.Port 8000)
    Check "切り離す前: 外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)

    # Connections that are already open must stop too
    $held = New-Object Net.Sockets.TcpClient
    try { $held.Connect($ctl.Host, $ctl.Port) } catch { }

    $out = New-Object byte[] 48; $ret = 0
    $req = New-IsolateRequest 1 7 $eps      # ADDRCONF | DNS | PERSIST
    $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, $req, $out, [ref]$ret)
    Check 'ISOLATE_EX (切り離し) が成功' ($e -eq 0) "(エラー $e)"
    Start-Sleep 1
    $i = Show-DriverInfo
    Check '状態が ON' ($i.State -eq 'ON')
    Check '再起動後のための記録ができた' ($i.Persisted)
    $r = Get-Record
    Check 'レジストリ: IsolateState = 1、IsolateConfig あり' ($r.State -eq 1 -and $r.HasConfig)
    Assert-Isolated $Server

    if ($held.Connected) {
        # Send something and wait for an answer. If even one byte arrives (or the signal that closes the
        # connection), traffic gets through. If it is blocked, there is a timeout or disconnect exception.
        $dead = $false
        try {
            $st = $held.GetStream(); $st.WriteTimeout = 3000; $st.ReadTimeout = 6000
            $bytes = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.0`r`n`r`n")
            $st.Write($bytes, 0, $bytes.Length)
            $buf = New-Object byte[] 16
            $null = $st.Read($buf, 0, 16)
        } catch { $dead = $true }
        Check '切り離す前から張ってあった接続も止まる' $dead
    } else { Note '事前の接続を張れなかったので、既存の接続が止まるかは確かめていない' }
    $held.Close()

    # Sending the same command again (replacing the allowed peers) keeps the isolation
    $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, $req, $out, [ref]$ret)
    Check '切り離し中にもう一度送っても成功 (入れ替え)' ($e -eq 0) "(エラー $e)"
    Check '入れ替えのあとも外には届かない' (-not (Test-Tcp $ctl.Host $ctl.Port 5000))

    $exe = Join-Path $here 'sheepdog.exe'
    if (Test-Path $exe) { Note 'エージェントによる切り離しは、このスクリプトでは見ない (scripts\vm-isolate-test.ps1)。ここの sheepdog.exe は Release と OffWithoutDriver の「isolate off」に使う' }
    Say '次: Restart-Computer で再起動し、-Phase AfterReboot -Server <同じ相手>' 'Cyan'
}

'AfterReboot' {
    $r = Get-Record
    Check 'レジストリ: IsolateState = 1 が残っている' ($r.State -eq 1)
    $ctl = Split-HostPort $Control
    $before = Get-SvcState $svc
    Say "再起動後のドライバ: $before"
    if ($before -ne 'RUNNING') {
        # demand start: the driver is not there until the agent service starts = traffic gets through until then
        Note "ドライバが読み込まれる前。この間、外に届くか: $(Test-Tcp $ctl.Host $ctl.Port 5000) (届くのが今の設計。文書の「起動してから読み込まれるまで」)"
        sc.exe start $svc | Out-Null
        Start-Sleep 3
    }
    Check 'ドライバが RUNNING' ((Get-SvcState $svc) -eq 'RUNNING')
    $i = Show-DriverInfo
    Check '状態が ON (起動時に戻した)' ($i.State -eq 'ON' -and $i.Restored)
    Check '通す相手の一覧も戻っている' ($i.Count -gt 0) "($($i.Count) 件)"
    Assert-Isolated $Server
}

'Unload' {
    # If this fails on the way, the cleanup at the end (finally) starts the agent again
    $null = Stop-AgentForTest 'デバイスを開いているため'
    $wasOn = ((Get-DriverInfo).State -eq 'ON')
    $ctl = Split-HostPort $Control
    $stopOut = @(sc.exe stop $svc)
    $stopOut | Where-Object { "$_".Trim() } | ForEach-Object { Note $_ }
    Wait-SvcState $svc 'STOPPED'
    $st = Get-SvcState $svc
    Check 'sc stop でドライバが STOPPED になる (RUNNING / NOT_STOPPABLE で残らない)' ($st -eq 'STOPPED') "($st)"
    if ($st -ne 'STOPPED' -and (($stopOut -join ' ') -match '1052')) {
        Note 'エラー 1052 = Windows がこのドライバを「止められないもの」として扱っている。.sys に WDM の印が付いていないか見る (-Phase Install)'
    }
    Check 'fltmc の一覧から消えた' (((fltmc.exe filters) -join "`n") -notmatch $svc)
    Check 'デバイスが無くなった' ((Get-DriverInfo).Error -band 0x10000000)
    Check 'WFP のフィルタが残っていない' ((Get-FilterCount) -eq 0)
    if ($wasOn) { Check '止めている間は外に届く (フィルタはドライバと一緒に消える)' (Test-Tcp $ctl.Host $ctl.Port 8000) }
    sc.exe start $svc | Out-Null
    Wait-SvcState $svc 'RUNNING'
    Check 'もう一度 sc start で RUNNING になる' ((Get-SvcState $svc) -eq 'RUNNING')
    if ($wasOn) { Start-Sleep 3 }   # 1.0.2.0: time until the isolation comes back from the record
    # "RUNNING" alone is not enough. A driver that cannot stop shows RUNNING with only its cleanup done and no device
    $i = Show-DriverInfo
    Check '起こし直したあと、GET_INFO が答える (デバイスが戻っている)' ($i.Error -eq 0) "(エラー $($i.Error -band 0xFFFFFFF))"
    if ($i.Error -eq 0 -and $i.CanConfig) { Check '起こし直したあと、設定は既定に戻っている (受けた回数が 0)' ($i.ConfigGeneration -eq 0) "(受けた回数 $($i.ConfigGeneration))" }
    if ($wasOn) {
        Check '記録から切り離しが戻る' ($i.State -eq 'ON' -and $i.Restored)
        Check '戻ったあとは外に届かない' (-not (Test-Tcp $ctl.Host $ctl.Port 5000))
    }
    # fltmc unload works as long as no process has the device open
    fltmc.exe unload $svc | ForEach-Object { if ("$_".Trim()) { Note $_ } }
    Wait-SvcState $svc 'STOPPED'
    $st = Get-SvcState $svc
    Check 'fltmc unload でも STOPPED になる' ($st -eq 'STOPPED') "($st)"
    Check 'fltmc unload のあと、デバイスが無い' ((Get-DriverInfo).Error -band 0x10000000)
    sc.exe start $svc | Out-Null
    Wait-SvcState $svc 'RUNNING'
    Check '読み込み直して RUNNING' ((Get-SvcState $svc) -eq 'RUNNING')
    $i = Get-DriverInfo
    Check '読み込み直したあと、GET_INFO が答える (デバイスが戻っている)' ($i.Error -eq 0) "(エラー $($i.Error -band 0xFFFFFFF))"
    Check '読み込み直したあと、minifilter として見えている (fltmc)' (((fltmc.exe filters) -join "`n") -match $svc)
    Restore-Agent
}

'Release' {
    $ctl = Split-HostPort $Control
    $exe = Join-Path $here 'sheepdog.exe'
    if (Test-Path $exe) {
        Say "エージェントのコマンドで解除: sheepdog.exe isolate off"
        Invoke-Native { & $exe isolate off } | ForEach-Object { Note $_ }
        Check 'sheepdog isolate off が成功' ($LASTEXITCODE -eq 0) "(終了コード $LASTEXITCODE)"
    } else {
        $out = New-Object byte[] 48; $ret = 0
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, (New-IsolateRequest 0 0 @()), $out, [ref]$ret)
        Check 'ISOLATE_EX (解除) が成功' ($e -eq 0) "(エラー $e)"
    }
    Start-Sleep 1
    $i = Show-DriverInfo
    Check '状態が OFF' ($i.State -eq 'OFF')
    Check 'レジストリ: IsolateState = 0' ((Get-Record).State -eq 0)
    Check 'WFP のフィルタが残っていない' ((Get-FilterCount) -eq 0)
    Check "外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
}

'Legacy' {
    # The same call as an old agent (response.c from the time of 1.0.0.0): a single ULONG
    $ctl = Split-HostPort $Control
    $ret = 0
    $i0 = Show-DriverInfo
    if ($i0.Error -ne 0) { Say 'ドライバに聞けない。先に -Phase Install を実行する。' 'Yellow'; exit 1 }
    if (-not $i0.CanIsolate) {
        # A version that does not isolate (1.1.0.0 and later): "isolate" is refused and blocks nothing. "release" succeeds.
        Check "始める前: 外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE, [BitConverter]::GetBytes([uint32]1), $null, [ref]$ret)
        Check '古い形の ISOLATE(1) をエラー 50 で断る' ($e -eq 50) "(エラー $e)"
        $out = New-Object byte[] 48
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, (New-IsolateRequest 1 7 @()), $out, [ref]$ret)
        Check 'ISOLATE_EX (切り離す) をエラー 50 で断る' ($e -eq 50) "(エラー $e)"
        Start-Sleep 1
        Check '断ったあと、状態の欄は OFF のまま' ((Get-DriverInfo).State -eq 'OFF')
        Check '断ったあとも、WFP に sheepdog のフィルタが無い' ((Get-FilterCount) -eq 0)
        Check "断ったあとも、外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
        Check '断ったあとも、ループバックに届く' (Test-Loopback)
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE, [BitConverter]::GetBytes([uint32]0), $null, [ref]$ret)
        Check '古い形の ISOLATE(0) (解く) は成功' ($e -eq 0) "(エラー $e)"
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, (New-IsolateRequest 0 0 @()), $out, [ref]$ret)
        Check 'ISOLATE_EX (解く) は成功し、ドライバの情報を返す' ($e -eq 0 -and $ret -ge 16) "(エラー $e / $ret バイト)"
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE, (New-Object byte[] 2), $null, [ref]$ret)
        Check '短すぎる ISOLATE はエラー 87' ($e -eq 87) "(エラー $e)"
        $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, (New-Object byte[] 8), $null, [ref]$ret)
        Check '短すぎる ISOLATE_EX はエラー 87' ($e -eq 87) "(エラー $e)"
        $e = [SdDrv]::Ioctl([SdDrv]::UNKNOWN, $null, $null, [ref]$ret)
        Check '取り決めに無い番号の命令はエラー 1' ($e -eq 1) "(エラー $e)"
        Check '記録 (IsolateState) を作っていない' (-not ((Get-Record).State -eq 1))
        break
    }
    $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE, [BitConverter]::GetBytes([uint32]1), $null, [ref]$ret)
    Check '古い形の ISOLATE(1) が成功' ($e -eq 0) "(エラー $e)"
    Start-Sleep 1
    $i = Show-DriverInfo
    Check '状態が ON、記録はしない (再起動で外れる = 古いエージェントの前提どおり)' ($i.State -eq 'ON' -and -not $i.Persisted)
    Check 'ループバックに届く' (Test-Loopback)
    Check '外には届かない' (-not (Test-Tcp $ctl.Host $ctl.Port 5000))
    $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE, [BitConverter]::GetBytes([uint32]0), $null, [ref]$ret)
    Check '古い形の ISOLATE(0) が成功' ($e -eq 0) "(エラー $e)"
    Start-Sleep 1
    Check '外に届く' (Test-Tcp $ctl.Host $ctl.Port 8000)
    # Flags that are not in the interface are refused
    $bad = New-IsolateRequest 1 ([uint32]2147483648) @()      # 0x80000000
    $e = [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, $bad, $null, [ref]$ret)
    Check '知らない印の付いた要求は断る' ($e -ne 0) "(エラー $e)"
    Check '断ったあとも切り離されていない' ((Get-DriverInfo).State -eq 'OFF')
}

'Recover' {
    # Assume the agent is broken and release using only the tools that come with Windows
    $ctl = Split-HostPort $Control
    $i = Show-DriverInfo
    if ($i.State -ne 'ON') { Say '切り離されていない。先に -Phase Isolate を実行する。' 'Yellow'; exit 1 }
    Say '手順 B: エージェントを止め、記録を 0 にして、ドライバを止める'
    if ((Get-SvcState $agentSvc) -eq 'RUNNING') { sc.exe stop $agentSvc | Out-Null; Wait-SvcState $agentSvc 'STOPPED' 30 }
    reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\$svc\Parameters" /v IsolateState /t REG_DWORD /d 0 /f | Out-Null
    sc.exe stop $svc | ForEach-Object { Note $_ }
    Wait-SvcState $svc 'STOPPED'
    Check 'ドライバが STOPPED' ((Get-SvcState $svc) -eq 'STOPPED')
    Check "外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
    sc.exe start $svc | Out-Null; Start-Sleep 3
    $i = Show-DriverInfo
    Check 'ドライバを起動し直しても切り離されない' ($i.State -eq 'OFF')
    Check '起動し直したあとも外に届く' (Test-Tcp $ctl.Host $ctl.Port 8000)
}

'OffWithoutDriver' {
    # "sheepdog isolate off" while the driver is not loaded: it must clear just the record.
    # A sheepdog.exe from the time when it asked the driver to isolate sets the record to 0; one that isolates by itself deletes the value. Either is fine
    $exe = Join-Path $here 'sheepdog.exe'
    if (-not (Test-Path $exe)) { Say 'sheepdog.exe をこのフォルダに置いてから実行する。' 'Yellow'; exit 1 }
    $i = Show-DriverInfo
    if ($i.State -ne 'ON' -or -not $i.Persisted) { Say '記録つきで切り離されていない。先に -Phase Isolate を実行する。' 'Yellow'; exit 1 }
    if ((Get-SvcState $agentSvc) -eq 'RUNNING') { sc.exe stop $agentSvc | Out-Null; Wait-SvcState $agentSvc 'STOPPED' 30 }
    sc.exe stop $svc | Out-Null
    Wait-SvcState $svc 'STOPPED'
    Check 'ドライバが STOPPED' ((Get-SvcState $svc) -eq 'STOPPED')
    Check '止めた時点では記録が 1 のまま' ((Get-Record).State -eq 1)
    Invoke-Native { & $exe isolate off } | ForEach-Object { Note $_ }
    Note "sheepdog isolate off の終了コード: $LASTEXITCODE (古い作りの sheepdog.exe は、デバイスが無いので 0 にならない)"
    $r = Get-Record
    Check '記録が 0 になったか、消えた' (-not $r.State) $(if ($null -eq $r.State) { '(消えた)' } else { "(IsolateState = $($r.State))" })
    sc.exe start $svc | Out-Null; Start-Sleep 3
    $i = Show-DriverInfo
    Check 'ドライバを起動し直しても切り離されない' ($i.State -eq 'OFF')
}

'Uninstall' {
    if ((Get-SvcState $agentSvc) -eq 'RUNNING') { sc.exe stop $agentSvc | Out-Null; Wait-SvcState $agentSvc 'STOPPED' 30 }
    # The same order as the installer's uninstall: (release the isolation) -> fltmc unload -> pnputil /delete-driver
    $ctl = Split-HostPort $Control
    $i = Get-DriverInfo
    $wasOn = ($i.Error -eq 0 -and $i.State -ne 'OFF')
    if ($wasOn -and -not $KeepIsolated) {
        $out = New-Object byte[] 48; $ret = 0
        [SdDrv]::Ioctl([SdDrv]::ISOLATE_EX, (New-IsolateRequest 0 0 @()), $out, [ref]$ret) | Out-Null
    }
    if ($wasOn -and $KeepIsolated) { Say '切り離したまま取り外す (-KeepIsolated)' }
    if ((Get-SvcState $svc) -eq 'RUNNING') {
        fltmc.exe unload $svc | ForEach-Object { if ("$_".Trim()) { Note $_ } }
        Wait-SvcState $svc 'STOPPED'
        $st = Get-SvcState $svc
        Check 'fltmc unload でドライバが止まる' ($st -ne 'RUNNING') "($st)"
        Check 'fltmc unload のあと、デバイスが無い' ((Get-DriverInfo).Error -band 0x10000000)
        if ($st -eq 'RUNNING') { Note 'sc stop で止め直す'; sc.exe stop $svc | ForEach-Object { if ("$_".Trim()) { Note $_ } }; Wait-SvcState $svc 'STOPPED' 5 }
    }
    if ($wasOn -and $KeepIsolated) {
        Check '切り離したまま止めても、フィルタは残らない' ((Get-FilterCount) -eq 0)
        Check "切り離したまま止めると、外 ($Control) に届く" (Test-Tcp $ctl.Host $ctl.Port 8000)
    }
    $oem = Get-ChildItem "$env:windir\INF\oem*.inf" -ErrorAction SilentlyContinue |
        Where-Object { (Get-Content $_.FullName -Raw) -match 'sheepdogsensor' -and (Get-Content $_.FullName -Raw) -match 'sheepdog-sensor\.sys' } |
        Select-Object -First 1
    if ($oem) {
        pnputil.exe /delete-driver $oem.Name /uninstall /force | ForEach-Object { Note $_ }
        Check 'pnputil /delete-driver が再起動なしで終わる' ($LASTEXITCODE -eq 0) "(終了コード $LASTEXITCODE。3010 = 再起動が要る)"
    }
    if ((Get-SvcState $svc) -ne 'ABSENT') { sc.exe delete $svc | Out-Null }
    Start-Sleep 1
    $left = Get-SvcState $svc
    if ($left -ne 'ABSENT') {
        # It stays waiting for deletion when the driver is still in memory (not completely stopped), or
        # when something has a handle to the service open (services.msc and so on)
        Note "サービスが残っている: 状態 $left。sc qc の結果:"
        sc.exe qc $svc | ForEach-Object { Note $_ }
    }
    Check 'サービスが無くなった (削除待ちで残らない)' ($left -eq 'ABSENT') "($left)"
    Check '記録 (Parameters) も無くなった' (-not (Test-Path $paramKey))
    Check 'WFP のフィルタが残っていない' ((Get-FilterCount) -eq 0)
}
}
} finally {
    # Even if a phase fails on the way, delete the placed record and start the stopped agent again
    if ($script:staleRecordPlaced) { Remove-StaleRecord; Note '後始末: StaleRecord が置いた記録を消した' }
    if ($script:agentStopped) { Restore-Agent; Note '後始末: 止めていたエージェントのサービスを起こし直した' }
}

if ($script:ng -gt 0) { Say "===== ${Phase}: NG が $($script:ng) 件 =====" 'Red'; exit 1 }
Say "===== ${Phase}: すべて OK =====" 'Green'
exit 0
