# Runs the agent tests INSIDE a Hyper-V test VM, over PowerShell Direct.
#
# For a PC that has sheepdog installed: the tests are built here
# (tests\run-agent-tests.bat build) and run in the VM, so that no test program
# runs beside a live sensor and a live service. Nothing is run on this PC; if
# the session cannot be opened, or the other end is not a virtual machine,
# nothing is run at all.
#
#   scripts\vm-agent-tests.ps1 -Credential (Get-Credential)            # all tests
#   scripts\vm-agent-tests.ps1 -Credential $c -Only localui_test -PreviewDir out\
#
# -PreviewDir: where to put what localui_test writes: the state as the tray answers it (state-*.json).
param(
    [string]$VMName = 'SHEEPDOG-VM',
    [Parameter(Mandatory = $true)][pscredential]$Credential,
    [string]$Only = '',
    [string]$PreviewDir = ''
)
$ErrorActionPreference = 'Stop'
$root  = Split-Path -Parent $PSScriptRoot
$tests = Join-Path $root 'build\tests'
if (-not (Test-Path (Join-Path $tests 'state_test.exe'))) { throw "build the tests first: tests\run-agent-tests.bat build" }

$s = New-PSSession -VMName $VMName -Credential $Credential
try {
    $model = Invoke-Command -Session $s -ScriptBlock { (Get-CimInstance Win32_ComputerSystem).Model }
    if ($model -ne 'Virtual Machine') { throw "the other end is not a virtual machine ($model): nothing was run" }

    $dir = Invoke-Command -Session $s -ScriptBlock {
        $d = Join-Path $env:TEMP ("sheepdog-agent-tests-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d, "$d\scratch", "$d\preview", "$d\rules", "$d\fx", "$d\signed" | Out-Null
        $d
    }
    Get-ChildItem $tests -Filter *.exe | ForEach-Object { Copy-Item $_.FullName -Destination $dir -ToSession $s }
    Copy-Item (Join-Path $tests 'fake.dll') -Destination $dir -ToSession $s
    Copy-Item (Join-Path $root 'build\sheepdog.exe'), (Join-Path $root 'build\sheepdogw.exe') -Destination $dir -ToSession $s
    Copy-Item (& (Join-Path $PSScriptRoot 'rules-all.ps1')) -Destination "$dir\rules" -ToSession $s
    # the stand-in files of update_test; the VM signs copies of them below
    Get-ChildItem (Join-Path $tests 'fx') -File | Where-Object { $_.Extension -in '.exe', '.dll' } |
        ForEach-Object { Copy-Item $_.FullName -Destination "$dir\fx" -ToSession $s }

    $failed = Invoke-Command -Session $s -ArgumentList $dir, $Only -ScriptBlock {
        param($d, $only)
        Set-Location $d
        $sc = "$d\scratch"
        # update_test wants files with a signature Windows accepts. Three code-signing
        # certificates that exist only in this VM, trusted only while the tests run:
        #   A  an organisation with a registration number     B  another organisation
        #   C  A's name without a registration number
        $certs = @(); $trusted = @(); $signNote = ''
        if (-not $only -or $only -eq 'update_test') {
            try {
                $subjects = [ordered]@{
                    a = 'CN=sheepdog test A, O=SD TEST ORG, SERIALNUMBER=TEST-0001, C=JP'
                    b = 'CN=sheepdog test B, O=SD OTHER ORG, SERIALNUMBER=TEST-0002, C=JP'
                    c = 'CN=sheepdog test C, O=SD TEST ORG, C=JP'
                }
                $by = @{}
                foreach ($k in $subjects.Keys) {
                    $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subjects[$k] -KeyUsage DigitalSignature `
                         -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(2)
                    $certs += $c; $by[$k] = $c
                    $pub = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$c.Export('Cert'))
                    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
                    $store.Open('ReadWrite'); $store.Add($pub); $store.Close()
                    $trusted += $pub.Thumbprint
                }
                $plan = @(
                    @('a', 'fx-other.exe', 'a-own.exe'), @('a', 'fx-other.exe', 'a-other.exe'),
                    @('a', 'fx-setup.exe', 'a-setup.exe'), @('b', 'fx-setup.exe', 'b-setup.exe'), @('c', 'fx-setup.exe', 'c-setup.exe'),
                    @('a', 'fx-setup-old.exe', 'a-setup-old.exe'),
                    @('a', 'fx-rules.dll', 'a-rules.dll'), @('b', 'fx-rules.dll', 'b-rules.dll'),
                    @('a', 'fx-rules-empty.dll', 'a-rules-empty.dll'), @('a', 'fx-rules-mislabel.dll', 'a-rules-mislabel.dll')
                )
                foreach ($x in $plan) {
                    Copy-Item "$d\fx\$($x[1])" "$d\signed\$($x[2])"
                    $r = Set-AuthenticodeSignature -FilePath "$d\signed\$($x[2])" -Certificate $by[$x[0]] -HashAlgorithm SHA256
                    if ($r.Status -ne 'Valid') { throw "signing $($x[2]): $($r.Status) $($r.StatusMessage)" }
                }
            } catch {
                $signNote = "  skip  the test certificates could not be made here: $($_.Exception.Message)"
                Get-ChildItem "$d\signed" -File -ErrorAction SilentlyContinue | Remove-Item -Force
            }
        }
        # apps_test: programs that came as packages (the Store's way), for it to ask Windows about:
        # one program file each of some packages this VM has (the folder they are in cannot be listed)
        if (-not $only -or $only -eq 'apps_test') {
            try {
                $found = @(Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.InstallLocation -like '*\WindowsApps\*' -and -not $_.IsFramework } |
                    ForEach-Object { Get-ChildItem $_.InstallLocation -Filter *.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 } |
                    Select-Object -First 40 -ExpandProperty FullName)
                [IO.File]::WriteAllLines("$sc\packaged.txt", $found, (New-Object Text.UTF8Encoding($false)))
            } catch { }
        }
        # the same programs with the same arguments as tests\run-agent-tests.bat
        $runs = @(
            @('state_test'),
            @('sink_test', $sc),
            @('rules_test', $sc, 'rules\sheepdog.rules'),
            @('isolate_test'),
            @('install_test', $sc, 'sheepdog.exe', 'sheepdogw.exe'),
            @('upload_test', $sc),
            @('ksource_test'),
            @('localui_test', "$d\preview"),
            @('update_test', $sc, "$d\fx", "$d\signed"),
            @('apps_test', $sc),
            @('netdev_test', $sc, 'rules\sheepdog.rules'),
            @('credwatch_test', $sc, 'rules\sheepdog.rules'),
            @('capuse_test', $sc),
            @('screens_test'),
            @('progseen_test', $sc, 'rules\sheepdog.rules'),
            @('hidden_test', $sc, 'rules\sheepdog.rules'),
            @('scripts_test', $sc, 'rules\sheepdog.rules'),
            @('gate_test', $sc, 'rules\sheepdog.rules'),
            @('manyfiles_test', $sc, 'rules\sheepdog.rules'),
            @('psread_test'),
            @('journal_test', $sc),
            @('vault_test', $sc),
            @('autoruns_test', $sc),
            @('stops_test', $sc),
            @('netblock_test', $sc),
            @('netpolicy_test', $sc),
            @('who_test'),
            @('start_test'),
            @('setupstub_test', $sc),
            @('dllplant_test', $sc, "$d\sheepdog.exe", "$d\sheepdogw.exe", "$d\fake.dll")
        )
        $bad = 0; $lines = @()
        if ($signNote) { $lines += $signNote }
        foreach ($r in $runs) {
            if ($only -and $r[0] -ne $only) { continue }
            $rest = @(); if ($r.Count -gt 1) { $rest = $r[1..($r.Count - 1)] }
            $out = & ".\$($r[0]).exe" @rest 2> "$d\$($r[0]).log"
            $code = $LASTEXITCODE
            $lines += @($out | Where-Object { $_ -cmatch '^  FAIL|^  skip|^  note|checks, ' })
            if ($code -ne 0) { $bad++; $lines += "[FAILED] $($r[0]) exit $code" }
        }
        # the test certificates go again: out of the trusted roots first
        foreach ($t in $trusted) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
            $store.Open('ReadWrite')
            $store.Certificates | Where-Object { $_.Thumbprint -eq $t } | ForEach-Object { $store.Remove($_) }
            $store.Close()
        }
        foreach ($c in $certs) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($c.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue }
        $left = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\My | Where-Object { $_.Subject -like 'CN=sheepdog test *' }).Count
        if ($left) { $bad++; $lines += "[FAILED] $left test certificate(s) are still in this VM's stores" }
        [pscustomobject]@{ Bad = $bad; Lines = $lines }
    }
    $failed.Lines | ForEach-Object { Write-Host $_ }
    $failed = $failed.Bad

    if ($PreviewDir) {
        New-Item -ItemType Directory -Force -Path $PreviewDir | Out-Null
        Copy-Item "$dir\preview\*" -Destination $PreviewDir -FromSession $s
    }
    if ($failed -eq 0) { Write-Host 'ALL AGENT TESTS PASSED (in the VM)' } else { Write-Host "[FAILED] $failed test program(s) failed (in the VM)"; exit 1 }
} finally { Remove-PSSession $s }
