# Reads real scripts with src\psread.c and holds the result against PowerShell's own reader, INSIDE a
# Hyper-V test VM. The scripts are only read (parsed), never run.
#
#   tests\run-agent-tests.bat build ; scripts\vm-psread.ps1 -Credential (Get-Credential)
#
# What is read: the scripts that Windows brings (in the VM), and those of this repository. Most of them
# also in pieces and with small changes; only those count that PowerShell itself reads without an error.
param(
    [string]$VMName = 'SHEEPDOG-VM',
    [Parameter(Mandatory = $true)][pscredential]$Credential,
    [int]$Changed = 4,              # changed copies of each script
    [int]$Seed = 7,                 # other changes with another number
    [string]$WrongTo = ''           # a folder: the scripts that were read in another way come here
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'build\tests\psread_test.exe'
if (-not (Test-Path $exe)) { throw 'build the tests first: tests\run-agent-tests.bat build' }
$own = Join-Path ([IO.Path]::GetTempPath()) "psread-$PID.zip"
$s = New-PSSession -VMName $VMName -Credential $Credential
try {
    if ((Invoke-Command -Session $s { (Get-CimInstance Win32_ComputerSystem).Model }) -ne 'Virtual Machine') { throw 'the other end is not a virtual machine: nothing was run' }
    Compress-Archive -Path (Get-ChildItem $root -Directory | Where-Object Name -NotIn 'build', 'dist', 'data' | Get-ChildItem -Recurse -Filter *.ps1 -File).FullName -DestinationPath $own -Force
    $d = Invoke-Command -Session $s { $d = Join-Path $env:TEMP "psread-$([guid]::NewGuid().ToString('N').Substring(0, 8))"; $null = New-Item -ItemType Directory $d, "$d\real"; $d }
    Copy-Item $exe, $own -Destination $d -ToSession $s
    $r = Invoke-Command -Session $s -ArgumentList $d, (Split-Path -Leaf $own), $Changed, $Seed {
        param($d, $zip, $changed, $seed)
        Expand-Archive "$d\$zip" "$d\own"
        # the work of the comparison in C#: PowerShell itself would need minutes for it
        Add-Type -ReferencedAssemblies ([psobject].Assembly.Location) -TypeDefinition @'
using System; using System.IO; using System.Text; using System.Collections.Generic; using System.Threading; using System.Threading.Tasks; using System.Management.Automation.Language;
public static class Pairs {
    public static int Made, Real;
    static void Put(StringBuilder b, char k, int a, int e) { b.Append(k).Append(' ').Append(a).Append(' ').Append(e).Append('\n'); }
    static void Walk(Token t, StringBuilder b, bool inner) {
        var g = t as StringExpandableToken;
        if (g != null && t.Kind == TokenKind.Generic) {
            /* a$(b'c) is taken as it stands, without an error, though the quote has no end: we say "not sure" to it */
            if (g.NestedTokens != null) foreach (var n in g.NestedTokens) if (n is StringLiteralToken && n.Text.StartsWith("$(")) b.Append('!');
            Put(b, '*', t.Extent.StartOffset, t.Extent.EndOffset); return;
        }
        int a = t.Extent.StartOffset, e = t.Extent.EndOffset;
        var s = t as StringToken;
        if (t.Kind == TokenKind.Comment) Put(b, 'c', a, e);
        else if (t.Kind == TokenKind.StringLiteral || t.Kind == TokenKind.StringExpandable || t.Kind == TokenKind.HereStringLiteral || t.Kind == TokenKind.HereStringExpandable) Put(b, 's', a, e);
        else if (t.Kind == TokenKind.Generic && t.Text.IndexOfAny(new[] { '\'', '"', '\u2018', '\u2019', '\u201a', '\u201b', '\u201c', '\u201d', '\u201e' }) >= 0) Put(b, '*', a, e);
        else if (inner) Put(b, t.Kind == TokenKind.Variable ? '*' : '-', a, e);         /* $name in a text: either is right */
        var x = t as StringExpandableToken;
        if (x != null && x.NestedTokens != null) foreach (var n in x.NestedTokens) Walk(n, b, true);
    }
    public static bool One(string dir, string text) {
        Token[] tokens; ParseError[] errors;
        if (text.Length == 0 || text.Length > 1000000 || text.IndexOf('\0') >= 0) return false;
        Parser.ParseInput(text, out tokens, out errors);
        if (errors.Length > 0) return false;
        var b = new StringBuilder();
        foreach (var t in tokens) Walk(t, b, false);
        if (b.ToString().IndexOf('!') >= 0) return false;
        string p = Path.Combine(dir, Interlocked.Increment(ref Made).ToString("d6"));
        File.WriteAllBytes(p + ".txt", Encoding.Unicode.GetBytes(text)); File.WriteAllText(p + ".map", b.ToString());
        return true;
    }
    static readonly string[] Bits = { "'", "\"", "#", "`", "$(", ")", "(", "{", "}", "''", "\"\"", "<#", "#>", "@'\n", "\n'@\n", "$a", " ", "\n", "`\n", "|", ",", ";", "+", "=", "'x'", "\"y\"", "a#b", "#c\n", "-f ", "&", ".", "::", "[", "]", "--% ", ">", "\u2019", "\u201e", "%", "1", "$a#b", "'x'#d\n", "\"$(1)\"", "@{", "@(" };
    /* pieces of a script with a few letters put in or taken out, until PowerShell takes some of them */
    static void Changed(string dir, string text, int want, Random R) {
        for (int tries = 0, got = 0; tries < want * 12 && got < want; tries++) {
            int len = Math.Min(text.Length, 60 + R.Next(1500)), at = R.Next(text.Length - len + 1);
            while (at > 0 && text[at - 1] != '\n') at--;
            var b = new StringBuilder(text, at, Math.Min(len, text.Length - at), len + 100);
            for (int k = 1 + R.Next(3); k > 0; k--) { int i = R.Next(b.Length); if (R.Next(4) == 0) b.Remove(i, 1); else b.Insert(i, Bits[R.Next(Bits.Length)]); if (b.Length == 0) b.Append(' '); }
            if (One(dir, b.ToString())) got++;
        }
    }
    /* every folder below the roots, one after the other, by all processors at once; the roots stand in their order */
    public static void All(string dir, string[] roots, int want, int seed, int seconds) {
        var seen = new HashSet<string>(); var clock = System.Diagnostics.Stopwatch.StartNew(); var folders = new List<string>();
        foreach (var r in roots) { var f = new List<string>(); f.Add(r); try { f.AddRange(Directory.GetDirectories(r)); } catch (Exception) { }
            if (f.Count > 2000) { var x = new Random(seed); for (int i = f.Count - 1; i > 0; i--) { int k = x.Next(i + 1); var h = f[i]; f[i] = f[k]; f[k] = h; } }     /* too many for one run: another part with another seed */
            folders.AddRange(f); }
        var top = new HashSet<string>(roots); int at = -1;
        Parallel.For(0, Environment.ProcessorCount, w => {
            for (int i; (i = Interlocked.Increment(ref at)) < folders.Count && clock.Elapsed.TotalSeconds < seconds; ) {
                string[] files;
                try { files = Directory.GetFiles(folders[i], "*.ps*1", top.Contains(folders[i]) ? SearchOption.TopDirectoryOnly : SearchOption.AllDirectories); } catch (Exception) { continue; }
                foreach (var p in files) {
                    string t;
                    if (clock.Elapsed.TotalSeconds > seconds) break;
                    if (!p.EndsWith(".ps1") && !p.EndsWith(".psm1") && !p.EndsWith(".psd1")) continue;
                    try { t = File.ReadAllText(p); } catch (Exception) { continue; }
                    lock (seen) if (t.Length == 0 || !seen.Add(t)) continue;
                    if (One(dir, t)) { Interlocked.Increment(ref Real); Changed(dir, t, want, new Random(seed * 1000003 + t.Length)); }
                }
            }
        });
    }
}
'@
        $from = @("$d\own", "$env:windir\System32\WindowsPowerShell\v1.0\Modules", "$env:windir\diagnostics", "$env:ProgramFiles\WindowsPowerShell", "$env:windir\WinSxS")
        $clock = [Diagnostics.Stopwatch]::StartNew()
        [Pairs]::All("$d\real", $from, $changed, $seed, 40)
        "$([Pairs]::Real) scripts, $([Pairs]::Made - [Pairs]::Real) changed pieces ($([int]$clock.Elapsed.TotalSeconds) s; PowerShell $($PSVersionTable.PSVersion); $env:NUMBER_OF_PROCESSORS processors)"
        & "$d\psread_test.exe" "$d\real"
        "exit $LASTEXITCODE"
    }
    if ($WrongTo) {
        $null = New-Item -ItemType Directory -Force $WrongTo
        foreach ($n in @($r | Select-String '^\s+(\d{6})\.txt' | ForEach-Object { $_.Matches[0].Groups[1].Value })) { Copy-Item "$d\real\$n.*" -Destination $WrongTo -FromSession $s }
    }
    Invoke-Command -Session $s -ArgumentList $d { param($d) Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    $r | Where-Object { $_ -cnotmatch '^  ok ' }
    if ($r[-1] -ne 'exit 0') { exit 1 }
} finally { Remove-PSSession $s; if (Test-Path $own) { Remove-Item $own } }
