# Everything that is checked inside the test VM, one after the other, with one sign-in:
# the agent tests, the rules, and the walks that are there. Nothing runs on this PC.
# One after the other on purpose: while one is connected, Windows refuses the next one ("the credential is invalid").
#
#   scripts\vm-all.ps1                      # the sign-in kept by: Get-Credential | Export-Clixml "$env:USERPROFILE\sheepdog-vm.xml"
#   scripts\vm-all.ps1 -Credential $c
#
# Build first: tests\run-agent-tests.bat build
param([string]$VMName = 'SHEEPDOG-VM', [pscredential]$Credential, [string]$Log = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Credential) { $Credential = Import-Clixml (Join-Path $env:USERPROFILE 'sheepdog-vm.xml') }
if (-not $Log) { $Log = Join-Path $root 'build\vm-all.log' }
Set-Content -LiteralPath $Log -Value "$(Get-Date -Format s) begin" -Encoding UTF8
$bad = 0
foreach ($step in 'scripts\vm-agent-tests.ps1', 'scripts\vm-rules-test.ps1', 'extra\vm-walk.ps1') {
    $file = Join-Path $root $step
    if (-not (Test-Path -LiteralPath $file)) { continue }
    Write-Host "=== $step" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    try { & $file -VMName $VMName -Credential $Credential *>&1 | ForEach-Object { Write-Host $_; Add-Content -LiteralPath $Log -Value "$_" -Encoding UTF8 } }
    catch { $global:LASTEXITCODE = 1; Write-Host "$_" -ForegroundColor Red; Add-Content -LiteralPath $Log -Value "stopped: $_" -Encoding UTF8 }
    if ($LASTEXITCODE) { $bad++ }
    Add-Content -LiteralPath $Log -Value "$(Get-Date -Format s) $step exit $LASTEXITCODE" -Encoding UTF8
}
if ($bad) { Write-Host "[FAILED] $bad of the steps (log: $Log)" -ForegroundColor Red; exit 1 }
Write-Host 'ALL VM CHECKS PASSED' -ForegroundColor Green
