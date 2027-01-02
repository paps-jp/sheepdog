# Sign sheepdog release binaries with the EV code signing certificate of PAPS, N.P.O.
#
# The certificate has to be reachable on this PC (its token or its cloud service is connected).
# To sign builds of your own, put the thumbprint of your certificate into $Thumbprint.
#
#   .\scripts\sign-release.ps1              sign build\sheepdog.exe, build\sheepdogw.exe, the
#                                           two build\sheepdog-gate-1*.dll and driver\build\sheepdog-sensor.sys (when present)
#   .\scripts\sign-release.ps1 -SkipSys     the exes and DLLs only (the usual release run: the
#                                           driver that ships is the Microsoft-signed package)
#   .\scripts\sign-release.ps1 -VerifyOnly  sign nothing; report the signature on each file
#   .\scripts\sign-release.ps1 -Setup       sign the one-file installer made by make-release.ps1:
#                                           dist\sheepdog-setup-<ver>-unsigned.exe is copied to
#                                           dist\sheepdog-setup-<ver>.exe and the copy is signed.
#                                           Refused unless the exes inside are signed already and the
#                                           file is the one make-release.ps1 wrote. Afterwards the signed
#                                           file unpacks itself (installing nothing) and every file inside
#                                           is compared with what make-release.ps1 recorded.
#                                           With -VerifyOnly: only that comparison and the signature.
#   .\scripts\sign-release.ps1 -Rules       sign the rules packs made by make-rules-pack.ps1:
#                                           dist\sheepdog-rules-<ver>-unsigned.dll is copied to
#                                           dist\sheepdog-rules-<ver>.dll and the copy is signed.
#                                           <ver> is the "# rules-version:" of rules\sheepdog.rules.
#                                           The same for sheepdog-rules-<ver>-registered, where there is one.
#                                           Refused when the rules file changed after the pack was made.
#
# Order for a release:
#   build.bat  ->  sign-release.ps1 -SkipSys  ->  make-release.ps1 -RequireSigned
#              ->  sign-release.ps1 -Setup
# Do not build again after signing: a rebuild writes new, unsigned exes.
#
# Exit code: 0 = every file that was to be signed carries a valid signature from
# the expected certificate, with a timestamp. 1 = anything else.

param(
    [switch]$SkipExe,
    [switch]$SkipSys,
    [switch]$VerifyOnly,
    [switch]$Setup,
    [switch]$Rules
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 started from PowerShell 7 inherits 7's PSModulePath and can then
# fail to load built-in commands (Get-FileHash, Get-AuthenticodeSignature). When running
# on 5.1, drop 7's module folders.
if ($PSVersionTable.PSVersion.Major -lt 6 -and $env:PSModulePath) {
    $own = Join-Path $PSHOME 'Modules'
    $keep = @($env:PSModulePath -split ';' | Where-Object { $_ -and $_ -notmatch '\\PowerShell\\' })
    if ($keep -notcontains $own) { $keep += $own }
    $env:PSModulePath = $keep -join ';'
}

$Root       = Split-Path -Parent $PSScriptRoot
$Thumbprint = 'D2D1404B2E5484A3EC2B5AC24EF52A0732BBCA6D'  # PAPS, N.P.O. EV Code Signing
$Signtool   = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
$TsaUrl     = 'http://time.certum.pl'

$Targets = @(
    @{ Path = Join-Path $Root 'build\sheepdog.exe';               Kind = 'exe'; Required = $true  },
    @{ Path = Join-Path $Root 'build\sheepdogw.exe';              Kind = 'exe'; Required = $true  },
    @{ Path = Join-Path $Root 'build\sheepdog-gate-1.dll';       Kind = 'exe'; Required = $true  },
    @{ Path = Join-Path $Root 'build\sheepdog-gate-1-x86.dll';   Kind = 'exe'; Required = $true  },
    @{ Path = Join-Path $Root 'driver\build\sheepdog-sensor.sys'; Kind = 'sys'; Required = $false }
)

function Test-Selected($t) {
    if ($t.Kind -eq 'exe' -and $SkipExe) { return $false }
    if ($t.Kind -eq 'sys' -and $SkipSys) { return $false }
    return $true
}

# Prints the signature and returns $true when it is one we would ship:
# valid chain, our certificate, and a timestamp (so it outlives the certificate).
function Test-Signature($path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    Write-Host ('{0,-10} {1}' -f $sig.Status, $path)
    if ($sig.SignerCertificate) {
        Write-Host ('           Signer : {0}' -f $sig.SignerCertificate.Subject)
        Write-Host ('           Issuer : {0}' -f $sig.SignerCertificate.Issuer)
        Write-Host ('           Valid  : {0} - {1}' -f $sig.SignerCertificate.NotBefore, $sig.SignerCertificate.NotAfter)
        Write-Host ('           Thumb  : {0}' -f $sig.SignerCertificate.Thumbprint)
    }
    if ($sig.TimeStamperCertificate) {
        Write-Host ('           Stamped: {0}' -f $sig.TimeStamperCertificate.Subject)
    }
    $problems = @()
    if ($sig.Status -eq 'NotSigned') { $problems += 'not signed' }
    else {
        if ($sig.Status -ne 'Valid') { $problems += "status is $($sig.Status): $($sig.StatusMessage)" }
        if (-not $sig.SignerCertificate) { $problems += 'no signer certificate' }
        elseif ($sig.SignerCertificate.Thumbprint -ne $Thumbprint) { $problems += 'signed by a different certificate than expected' }
        if (-not $sig.TimeStamperCertificate) { $problems += 'no timestamp' }
    }
    foreach ($p in $problems) { Write-Host "           PROBLEM: $p" -ForegroundColor Red }
    return ($problems.Count -eq 0)
}

# ---------------------------------------------------------------- the one-file installer
# One rules pack: signs dist\sheepdog-rules-<Name>.dll, or says why not. Returns $true when it is ready
function Confirm-Pack([string]$rulesFile, [string]$Name) {
    $text = [IO.File]::ReadAllText($rulesFile, (New-Object Text.UTF8Encoding($false)))
    $m = [regex]::Match($text, '(?m)^\s*# rules-version:[ \t]*(\S+)[ \t]*\r?$')
    if (-not $m.Success) { throw 'rules\sheepdog.rules has no "# rules-version:" line' }
    $ver = $m.Groups[1].Value
    $src = Join-Path $Root "dist\sheepdog-rules-$Name-unsigned.dll"
    $dst = Join-Path $Root "dist\sheepdog-rules-$Name.dll"
    if (-not (Test-Path -LiteralPath "$src.json")) { throw "missing: $src.json (run make-rules-pack.ps1 first)" }
    $meta = Get-Content -LiteralPath "$src.json" -Raw | ConvertFrom-Json
    if ($meta.version -ne $ver) { throw "the pack on disk is version $($meta.version), the rules file says $ver" }
    if (-not $VerifyOnly) {
        if (-not (Test-Path -LiteralPath $src)) { throw "missing: $src (run make-rules-pack.ps1 first)" }
        if ((Get-FileHash -LiteralPath $rulesFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $meta.rulesSha256) {
            throw 'the rules changed after the pack was made. Raise "# rules-version:" and run make-rules-pack.ps1 again.'
        }
        if ((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant() -ne $meta.sha256) {
            throw "$src is not the file make-rules-pack.ps1 wrote (hash differs). Run make-rules-pack.ps1 again."
        }
        if (-not (Test-Path -LiteralPath $Signtool)) { throw "signtool not found: $Signtool" }
        Copy-Item -LiteralPath $src -Destination $dst -Force
        Write-Host "Signing: $dst" -ForegroundColor Cyan
        & $Signtool sign /v /sha1 $Thumbprint /fd SHA256 /tr $TsaUrl /td SHA256 $dst | Out-Host
        if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $dst -Force; throw "signtool failed on $dst (exit $LASTEXITCODE)" }
    }
    if (-not (Test-Path -LiteralPath $dst)) { Write-Host "MISSING    $dst" -ForegroundColor Red; return $false }
    Write-Host "`n--- Verification ---" -ForegroundColor Green
    if (-not (Test-Signature $dst)) {
        if (-not $VerifyOnly) { Remove-Item -LiteralPath $dst -Force }
        Write-Host "`nThe rules pack is not ready to ship." -ForegroundColor Red
        return $false
    }
    $hash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$dst.sha256", ("{0}  {1}`n" -f $hash, (Split-Path -Leaf $dst)), (New-Object Text.UTF8Encoding($false)))
    Write-Host "`nReady: $dst" -ForegroundColor Green
    Write-Host "       version $ver, $($meta.rules) rules, SHA-256 $hash"
    return $true
}

if ($Rules) {
    $plain = & (Join-Path $PSScriptRoot 'rules-all.ps1') -Plain
    $m = [regex]::Match([IO.File]::ReadAllText($plain), '(?m)^\s*# rules-version:[ \t]*(\S+)[ \t]*\r?$')
    if (-not $m.Success) { throw 'rules\sheepdog.rules has no "# rules-version:" line' }
    $name = $m.Groups[1].Value
    if (-not (Confirm-Pack $plain $name)) { exit 1 }
    # the definitions that are kept apart, for registered PCs (make-rules-pack.ps1)
    $both = & (Join-Path $PSScriptRoot 'rules-all.ps1')
    if ((Get-FileHash -LiteralPath $both).Hash -ne (Get-FileHash -LiteralPath $plain).Hash) {
        if (-not (Confirm-Pack $both "$name-registered")) { exit 1 }
    }
    Write-Host "`nPut every pack above into the console's installer folder (docs\server-ops.ja.md 4.7) and roll out $name."
    exit 0
}

if ($Setup) {
    $header = Get-Content -LiteralPath (Join-Path $Root 'src\sheepdog.h') -Raw
    if ($header -notmatch '#define\s+SD_VERSION\s+"([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)"') { throw 'SD_VERSION not found in src\sheepdog.h' }
    $ver = $Matches[1]
    $src = Join-Path $Root "dist\sheepdog-setup-$ver-unsigned.exe"
    $dst = Join-Path $Root "dist\sheepdog-setup-$ver.exe"
    if (-not (Test-Path -LiteralPath "$src.json")) { throw "missing: $src.json (run make-release.ps1 -RequireSigned first)" }
    $meta = Get-Content -LiteralPath "$src.json" -Raw | ConvertFrom-Json
    if ($meta.version -ne $ver) { throw "the installer on disk is version $($meta.version), the source says $ver" }

    if (-not $VerifyOnly) {
        if (-not (Test-Path -LiteralPath $src)) { throw "missing: $src (run make-release.ps1 -RequireSigned first)" }
        if (-not $meta.payloadSigned) { throw 'the exes inside this installer are not signed (it was made without -RequireSigned). Not signing it.' }
        if ((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant() -ne $meta.sha256) {
            throw "$src is not the file make-release.ps1 wrote (hash differs). Run make-release.ps1 -RequireSigned again."
        }
        if (-not (Test-Path -LiteralPath $Signtool)) { throw "signtool not found: $Signtool" }
        Copy-Item -LiteralPath $src -Destination $dst -Force
        Write-Host "Signing: $dst" -ForegroundColor Cyan
        & $Signtool sign /v /sha1 $Thumbprint /fd SHA256 /tr $TsaUrl /td SHA256 $dst
        if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $dst -Force; throw "signtool failed on $dst (exit $LASTEXITCODE)" }
    }
    if (-not (Test-Path -LiteralPath $dst)) { Write-Host "MISSING    $dst" -ForegroundColor Red; exit 1 }

    Write-Host "`n--- Verification ---" -ForegroundColor Green
    $bad = 0
    if (-not (Test-Signature $dst)) { $bad++ }
    # what is inside the signed file: unpack (installs nothing) and compare with the record
    $check = Join-Path $Root ("build\setup\verify-{0}" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $check) | Out-Null
    $p = Start-Process -FilePath $dst -ArgumentList '--extract-to', "`"$check`"" -Wait -PassThru -WindowStyle Hidden
    try {
        if ($p.ExitCode -ne 0) { Write-Host "           PROBLEM: the installer could not unpack itself (exit $($p.ExitCode))" -ForegroundColor Red; $bad++ }
        else {
            $want = @($meta.files.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
            $got = @(Get-ChildItem -LiteralPath $check -Recurse -File | ForEach-Object { $_.FullName.Substring($check.Length + 1).Replace('\', '/') } | Sort-Object)
            if (Compare-Object $want $got) { Write-Host "           PROBLEM: the files inside are not the recorded ones ($($got -join ', '))" -ForegroundColor Red; $bad++ }
            foreach ($name in $want) {
                $f = Join-Path $check $name.Replace('/', '\')
                if (-not (Test-Path -LiteralPath $f)) { continue }
                if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -ne $meta.files.$name) {
                    Write-Host "           PROBLEM: $name inside differs from the release" -ForegroundColor Red; $bad++
                }
                if ($name -match '\.(exe|dll)$' -and -not (Test-Signature $f)) { $bad++ }
            }
            Write-Host ("           inside : {0} files, same as dist\sheepdog-{1}\" -f $got.Count, $ver)
        }
    } finally {
        if (Test-Path -LiteralPath $check) { Remove-Item -LiteralPath $check -Recurse -Force }
    }
    if ($bad) {
        if (-not $VerifyOnly) { Remove-Item -LiteralPath $dst -Force }
        Write-Host "`nThe one-file installer is not ready to ship ($bad problem(s))." -ForegroundColor Red
        exit 1
    }
    $hash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$dst.sha256", ("{0}  {1}`n" -f $hash, (Split-Path -Leaf $dst)), (New-Object Text.UTF8Encoding($false)))
    Write-Host "`nReady: $dst" -ForegroundColor Green
    Write-Host "       SHA-256 $hash"
    Write-Host '       Put this file into the console''s installer folder (docs\server-ops.ja.md 4.5).'
    exit 0
}

if ($VerifyOnly) {
    $bad = 0
    foreach ($t in $Targets) {
        if (-not (Test-Selected $t)) { continue }
        if (Test-Path -LiteralPath $t.Path) {
            if (-not (Test-Signature $t.Path)) { $bad++ }
        } elseif ($t.Required) {
            Write-Host "MISSING    $($t.Path)" -ForegroundColor Red
            $bad++
        } else {
            Write-Host "MISSING    $($t.Path) (optional)"
        }
    }
    if ($bad) { Write-Host "`n$bad file(s) are not ready to ship." -ForegroundColor Red; exit 1 }
    Write-Host "`nAll files carry a valid, timestamped signature." -ForegroundColor Green
    exit 0
}

if (-not (Test-Path -LiteralPath $Signtool)) { throw "signtool not found: $Signtool" }

$signed = @()
foreach ($t in $Targets) {
    if (-not (Test-Selected $t)) { continue }
    if (-not (Test-Path -LiteralPath $t.Path)) {
        if ($t.Required) { throw "missing: $($t.Path) (run build.bat first)" }
        Write-Host "skip (missing): $($t.Path)" -ForegroundColor Yellow
        continue
    }

    # /sha1 : pick cert by thumbprint (unambiguous, picks the one SimplySign exposes)
    # /fd   : file digest algorithm
    # /tr   : RFC 3161 timestamp URL (modern)
    # /td   : timestamp digest algorithm
    # /ph   : include page hashes (helpful for drivers)
    # /v    : verbose
    $signArgs = @(
        'sign', '/v', '/sha1', $Thumbprint, '/fd', 'SHA256',
        '/tr', $TsaUrl, '/td', 'SHA256', '/ph',
        $t.Path
    )
    Write-Host "Signing: $($t.Path)" -ForegroundColor Cyan
    & $Signtool @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool failed on $($t.Path) (exit $LASTEXITCODE)" }
    $signed += $t.Path
}

Write-Host "`n--- Verification ---" -ForegroundColor Green
$bad = 0
foreach ($p in $signed) {
    if (-not (Test-Signature $p)) { $bad++ }
}
if ($signed.Count -eq 0) { Write-Host 'Nothing was signed.' -ForegroundColor Yellow; exit 1 }
if ($bad) { Write-Host "`n$bad signed file(s) failed verification." -ForegroundColor Red; exit 1 }
Write-Host "`nSigned and verified: $($signed.Count) file(s)." -ForegroundColor Green
Write-Host 'Next: .\scripts\make-release.ps1 -RequireSigned   (do not rebuild first)'
