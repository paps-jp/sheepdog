# The rules file the PCs get, for the other scripts: rules\sheepdog.rules, with the definitions that
# are kept apart after it where they are there (tools\rules_all.py). Writes build\all\sheepdog.rules
# and returns its path.
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\rules_all.py'
$path = & python $tool
if ($LASTEXITCODE -ne 0 -or -not $path -or -not (Test-Path -LiteralPath $path)) { throw 'tools\rules_all.py failed: the rules file was not made (python is needed)' }
$path
