# The rules file for the other scripts (tools\rules_all.py): rules\sheepdog.rules, with the definitions
# that are kept apart after it where they are there. Writes build\all\sheepdog.rules and returns its path.
# -Plain: without them, for what anybody may have (the installer). Writes build\plain\sheepdog.rules.
param([switch]$Plain)
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\rules_all.py'
$path = if ($Plain) { & python $tool --plain } else { & python $tool }
if ($LASTEXITCODE -ne 0 -or -not $path -or -not (Test-Path -LiteralPath $path)) { throw 'tools\rules_all.py failed: the rules file was not made (python is needed)' }
$path
