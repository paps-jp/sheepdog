# Makes the rules pack that PCs fetch by themselves: rules\sheepdog.rules (with the definitions
# that are kept apart, where they are there: scripts\rules-all.ps1) inside
# dist\sheepdog-rules-<version>-unsigned.dll (no code, see src\rulespack.rc).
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
#   .\scripts\sign-release.ps1 -Rules     -> dist\sheepdog-rules-<version>.dll (signed)
#   put that file into the console's installer folder and name it in rollout.json
#   (docs\server-ops.ja.md 4.7)
#
# Exit code: 0 = the pack was written. 1 = anything else.
param(
    [string]$Rules = ''
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Rules) { $Rules = & (Join-Path $PSScriptRoot 'rules-all.ps1') }
if (-not (Test-Path -LiteralPath $Rules)) { throw "missing: $Rules" }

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
$out = Join-Path $dist "sheepdog-rules-$ver-unsigned.dll"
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
Write-Host 'next       : .\scripts\sign-release.ps1 -Rules'
exit 0
