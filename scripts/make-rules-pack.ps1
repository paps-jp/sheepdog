# Makes the rules packs that PCs fetch by themselves (no code, see src\rulespack.rc):
#   dist\sheepdog-rules-<version>-unsigned.dll             rules\sheepdog.rules
#   dist\sheepdog-rules-<version>-registered-unsigned.dll  the same with the definitions that are kept
#       apart after it, for registered PCs only; made where they are there (tools\rules_all.py). The
#       pack itself says a version one higher in the last number than the one in its name.
#
#   .\scripts\make-rules-pack.ps1
#
# The version is the "# rules-version: a.b.c.d" line of the rules file. Raise it whenever a
# rule changes: a PC takes a pack only when its version is higher than the rules it has.
#
# Order for a rules release:
#   edit rules\sheepdog.rules, raise "# rules-version:"
#   python tools\rules_test.py            (every rule still fires on its sample, in a test VM)
#   .\scripts\make-rules-pack.ps1
#   .\scripts\sign-release.ps1 -Rules     -> the same names without "-unsigned" (signed)
#   put every one of them into the console's installer folder and name <version> in rollout.json
#   (docs\server-ops.ja.md 4.7)
#
# Exit code: 0 = the packs were written. 1 = anything else.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
# one pack from one rules file
function New-Pack([string]$Rules, [string]$Name) {
    $text = [IO.File]::ReadAllText($Rules, (New-Object Text.UTF8Encoding($false)))
    $m = [regex]::Match($text, '(?m)^\s*# rules-version:[ \t]*(\S+)[ \t]*\r?$')
    if (-not $m.Success) { throw 'the rules file has no "# rules-version: a.b.c.d" line' }
    $ver = $m.Groups[1].Value
    if ($ver -notmatch '^(\d{1,5})\.(\d{1,5})\.(\d{1,5})\.(\d{1,5})$') { throw "rules-version '$ver' is not four numbers with dots between" }
    $parts = @($Matches[1], $Matches[2], $Matches[3], $Matches[4] | ForEach-Object { [int]$_ })
    if ($parts | Where-Object { $_ -gt 65535 }) { throw "rules-version '$ver': every number must be 65535 or less" }
    $count = ([regex]::Matches($text, '(?m)^\s*\[rule\]')).Count
    if ($count -lt 1) { throw 'the rules file holds no [rule]' }
    if ($text -match '(?m)^\s*respond\s*=') {
        $kills = ([regex]::Matches($text, '(?m)^\s*respond\s*=')).Count
        Write-Host "note: $kills rule(s) carry 'respond = ...' (they end a process by themselves on every PC that takes this pack)" -ForegroundColor Yellow
    }

    $dist = Join-Path $Root 'dist'
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $out = Join-Path $dist "sheepdog-rules-$Name-unsigned.dll"
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    # stderr is joined inside cmd: with -ErrorAction Stop, PowerShell 5.1 ends the script at the
    # first line a native program writes to stderr (vcvars64.bat writes one when vswhere is not on PATH)
    $log = @(& cmd.exe /c "`"$(Join-Path $PSScriptRoot 'build-rules-pack.bat')`" `"$Rules`" `"$out`" $($parts -join ' ') 2>&1" | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $out)) { throw ("build-rules-pack.bat failed (exit $LASTEXITCODE).`n" + ($log -join "`n")) }

    $meta = [ordered]@{
        version     = $ver
        rules       = $count
        rulesSha256 = (Get-FileHash -LiteralPath $Rules -Algorithm SHA256).Hash.ToLowerInvariant()
        sha256      = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [IO.File]::WriteAllText("$out.json", ($meta | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Write-Host "rules pack : $out"
    Write-Host "             version $ver, $count rules, $((Get-Item -LiteralPath $out).Length) bytes"
}

$plain = & (Join-Path $PSScriptRoot 'rules-all.ps1') -Plain
$m = [regex]::Match([IO.File]::ReadAllText($plain), '(?m)^\s*# rules-version:[ \t]*(\S+)[ \t]*\r?$')
$name = $m.Groups[1].Value                      # New-Pack stops at one that is not a version
New-Pack $plain $name
$both = & (Join-Path $PSScriptRoot 'rules-all.ps1')
$old = Join-Path $Root "dist\sheepdog-rules-$name-registered-unsigned.dll"
if ((Get-FileHash -LiteralPath $both).Hash -ne (Get-FileHash -LiteralPath $plain).Hash) { New-Pack $both "$name-registered" }
else { Remove-Item -LiteralPath $old, "$old.json" -Force -ErrorAction SilentlyContinue }
Write-Host 'next       : .\scripts\sign-release.ps1 -Rules'
exit 0
