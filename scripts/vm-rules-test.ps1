# Runs tools\rules_test.py with the agent's part INSIDE a Hyper-V test VM, over PowerShell Direct.
#
# For a PC that has sheepdog installed: the events are written here (python, no agent),
# build\sheepdog.exe replays them in the VM against the rules the PCs get, and what it raised
# is compared here. The agent is not run on this PC; if the session cannot be opened, or the
# other end is not a virtual machine, nothing is run at all.
#
#   scripts\vm-rules-test.ps1 -Credential (Get-Credential)
param(
    [string]$VMName = 'SHEEPDOG-VM',
    [Parameter(Mandatory = $true)][pscredential]$Credential
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe  = Join-Path $root 'build\sheepdog.exe'
if (-not (Test-Path $exe)) { throw "build first: .\build.bat" }
$work = Join-Path $root 'build\rules-test'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$xml = Join-Path $work 'events.xml'; $out = Join-Path $work 'alerts.jsonl'; $err = Join-Path $work 'stderr.txt'
foreach ($f in $out, $err) { if (Test-Path $f) { Clear-Content -LiteralPath $f } }

& python (Join-Path $root 'tools\rules_test.py') --emit $xml
if ($LASTEXITCODE -ne 0) { throw "tools\rules_test.py --emit failed" }

$s = New-PSSession -VMName $VMName -Credential $Credential
try {
    $model = Invoke-Command -Session $s -ScriptBlock { (Get-CimInstance Win32_ComputerSystem).Model }
    if ($model -ne 'Virtual Machine') { throw "the other end is not a virtual machine ($model): nothing was run" }
    $dir = Invoke-Command -Session $s -ScriptBlock {
        $d = Join-Path $env:TEMP ("sheepdog-rules-test-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d | Out-Null
        $d
    }
    Copy-Item $exe, $xml, (& (Join-Path $PSScriptRoot 'rules-all.ps1')) -Destination $dir -ToSession $s
    $code = Invoke-Command -Session $s -ArgumentList $dir -ScriptBlock {
        param($d)
        Set-Location $d
        $p = Start-Process -FilePath "$d\sheepdog.exe" -ArgumentList 'test', 'events.xml', '--rules', 'sheepdog.rules', '--out', 'alerts.jsonl', '--offline' `
                 -WorkingDirectory $d -NoNewWindow -Wait -PassThru -RedirectStandardError "$d\stderr.txt" -RedirectStandardOutput "$d\stdout.txt"
        if (-not (Test-Path "$d\alerts.jsonl")) { Set-Content -LiteralPath "$d\alerts.jsonl" -Value '' -NoNewline }
        $p.ExitCode
    }
    Copy-Item -FromSession $s -Path "$dir\alerts.jsonl" -Destination $out
    Copy-Item -FromSession $s -Path "$dir\stderr.txt" -Destination $err
    Write-Host "the agent in the VM: exit $code"
} finally {
    Remove-PSSession $s
}

& python (Join-Path $root 'tools\rules_test.py') --check $out $err
if ($LASTEXITCODE -ne 0) { Write-Host "[FAILED] the rules (agent in the VM)"; exit 1 }
Write-Host "RULES OK (agent in the VM)"
